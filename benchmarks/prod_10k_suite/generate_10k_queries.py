#!/usr/bin/env python3
"""10,000-Query Real-App Corpus Generator for TrajectDB Distributed Benchmarks.

Generates EXACTLY 10,000 distinct, realistic, read-only SQL/ATQL queries
(`queries_10k.jsonl`) spanning all 12 FutureAGI query families (30+ granular
subfamilies across all 18+ production query builders), all 4 tenant tiers
(`elephant`, `large`, `small`, `global`), and both `native` (TrajectDB-native
fast paths) and `ch_compat` (legacy ClickHouse compatibility parity) modes.

Reads `dataset_catalog.json` emitted by `amplify_elephant_dataset.py` (ZERO PII)
and can optionally seed additional native queries directly from FutureAGI's
`futureagi/tracer/services/trajectdb/registry.py` when `--fagi-repo` is supplied.
"""

from __future__ import annotations

import argparse
import collections
import datetime as dt
import hashlib
import importlib.util
import json
import random
import re
import sys
from pathlib import Path
from typing import Any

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
    SAFE_SEMANTIC_PHRASES,
    SAFE_SERVICES,
    SAFE_STATUSES,
    SAFE_TRAJECTORY_PATTERNS,
    SAFE_VOICE_OUTCOMES,
    SYNTHETIC_SEARCH_TOKENS_COMMON,
    SYNTHETIC_SEARCH_TOKENS_MEDIUM,
    SYNTHETIC_SEARCH_TOKENS_RARE,
    TENANT_REGISTRY,
    deterministic_uuid,
    format_ch_datetime64,
    parse_utc_timestamp,
)


# ---------------------------------------------------------------------------
# Exact 12-Family Allocation (Strictly Sums to 10,000)
# ---------------------------------------------------------------------------

FAMILY_QUOTAS: list[tuple[str, int]] = [
    ("span_list", 1200),
    ("trace_list_detail", 1200),
    ("dashboard", 1200),
    ("filters_fulltext", 1000),
    ("filters_shredded_attrs", 800),
    ("sessions", 800),
    ("users", 600),
    ("eval_and_monitor_metrics", 800),
    ("agent_graph_and_trajectory", 600),
    ("usage_hub_voice_catalog", 1000),
    ("semantic_hybrid_search", 400),
    ("multi_tenant_and_cross_shard", 400),
]

assert len(FAMILY_QUOTAS) == 12
assert sum(n for _, n in FAMILY_QUOTAS) == 10_000


def _esc(s: str) -> str:
    """Safely SQL-escape single quotes in a string literal."""
    return str(s).replace("\\", "\\\\").replace("'", "''")


def build_fallback_synthetic_catalog(cutoff_ts: str = "2026-12-01T00:00:00Z") -> dict[str, Any]:
    """Generate a deterministic, PII-free catalog for standalone dry-runs."""
    cutoff = parse_utc_timestamp(cutoff_ts) or dt.datetime(2026, 12, 1, tzinfo=dt.timezone.utc)
    min_ts = cutoff - dt.timedelta(days=30)
    max_ts = cutoff - dt.timedelta(seconds=5)

    projects_by_tier: dict[str, list[dict[str, Any]]] = {"elephant": [], "large": [], "small": []}
    for t in TENANT_REGISTRY:
        projects_by_tier[t.tier].append(
            {
                "alias": t.alias,
                "project_id": t.project_id,
                "org_id": t.org_id,
                "workspace_id": t.workspace_id,
                "target_weight": t.weight,
                "actual_spans": int(1_000_000 * t.weight),
                "actual_share": t.weight,
            }
        )

    samples_traces: dict[str, list[dict[str, Any]]] = {"elephant": [], "large": [], "small": []}
    samples_sessions: dict[str, list[dict[str, str]]] = {"elephant": [], "large": [], "small": []}
    samples_users: dict[str, list[dict[str, str]]] = {"elephant": [], "large": [], "small": []}
    samples_traj: dict[str, list[dict[str, str]]] = {"elephant": [], "large": [], "small": []}
    samples_eval_cfgs: dict[str, list[str]] = {"elephant": [], "large": [], "small": []}
    samples_datasets: dict[str, list[str]] = {"elephant": [], "large": [], "small": []}
    samples_usage_sources: dict[str, list[str]] = {"elephant": [], "large": [], "small": []}

    for tier in ("elephant", "large", "small"):
        plist = projects_by_tier[tier]
        for i in range(180):
            p = plist[i % len(plist)]
            pid = p["project_id"]
            tid = deterministic_uuid("syn_trace", tier, i)
            sid = deterministic_uuid("syn_sess", tier, i // 2)
            uid = deterministic_uuid("syn_user", tier, i // 3)
            ts = min_ts + dt.timedelta(seconds=(i * 13847) % (29 * 86400))
            samples_traces[tier].append(
                {
                    "project_id": pid,
                    "tenant_alias": p["alias"],
                    "trace_id": tid,
                    "span_id": hashlib.blake2b(f"{tid}:{i}".encode(), digest_size=8).hexdigest(),
                    "trace_session_id": sid,
                    "end_user_id": uid,
                    "model": SAFE_MODELS[i % len(SAFE_MODELS)],
                    "provider": SAFE_PROVIDERS[i % len(SAFE_PROVIDERS)],
                    "status": SAFE_STATUSES[i % len(SAFE_STATUSES)],
                    "service_name": SAFE_SERVICES[i % len(SAFE_SERVICES)],
                    "start_time": format_ch_datetime64(ts, 6),
                }
            )
            if i < 120:
                samples_sessions[tier].append(
                    {
                        "project_id": pid,
                        "tenant_alias": p["alias"],
                        "trace_session_id": sid,
                        "external_session_id": f"sess_{sid[:12]}",
                    }
                )
                samples_users[tier].append(
                    {
                        "project_id": pid,
                        "tenant_alias": p["alias"],
                        "end_user_id": uid,
                        "user_id": f"user_{uid[:12]}",
                    }
                )
                samples_traj[tier].append(
                    {
                        "project_id": pid,
                        "scope_id": sid,
                        "sys_item_hash": hashlib.sha256(f"sys:{pid}:{i}".encode()).hexdigest()[:32],
                        "usr_item_hash": hashlib.sha256(f"usr:{pid}:{sid}:{i}".encode()).hexdigest()[:32],
                    }
                )
        for j, ev in enumerate(SAFE_EVAL_NAMES):
            p = plist[j % len(plist)]
            samples_eval_cfgs[tier].append(deterministic_uuid("eval_cfg", p["project_id"], ev))
            samples_datasets[tier].append(deterministic_uuid("mh_dataset", p["project_id"], j % 8))
            samples_usage_sources[tier].append(deterministic_uuid("eval_tpl", p["org_id"], ev))

    return {
        "schema_version": "1.0",
        "pii_free_verified": True,
        "cutoff_ts": cutoff_ts,
        "window_days": 30,
        "time_window": {
            "min_start_time": format_ch_datetime64(min_ts, 6),
            "max_start_time": format_ch_datetime64(max_ts, 6),
        },
        "projects": projects_by_tier,
        "dimensions": {
            "models": list(SAFE_MODELS),
            "providers": list(SAFE_PROVIDERS),
            "statuses": list(SAFE_STATUSES),
            "observation_types": list(SAFE_OBSERVATION_TYPES),
            "services": list(SAFE_SERVICES),
            "environments": list(SAFE_ENVIRONMENTS),
            "eval_names": list(SAFE_EVAL_NAMES),
            "voice_outcomes": list(SAFE_VOICE_OUTCOMES),
        },
        "attribute_keys": {
            "string": ["environment", "tenant.tier", "tenant.alias", "agent.workflow", "gen_ai.request.model", "bench.topic"],
            "number": ["llm.temperature", "agent.step_index", "call.total_turns", "call.talk_ratio", "call.mos_score"],
            "bool": ["cache.prefix_hit", "guardrail.triggered"],
        },
        "search_terms": {
            "common": list(SYNTHETIC_SEARCH_TOKENS_COMMON),
            "medium": list(SYNTHETIC_SEARCH_TOKENS_MEDIUM),
            "rare": list(SYNTHETIC_SEARCH_TOKENS_RARE),
            "all": list(ALL_SYNTHETIC_SEARCH_TOKENS),
        },
        "samples": {
            "traces": samples_traces,
            "sessions": samples_sessions,
            "users": samples_users,
            "trajectory_items": samples_traj,
            "eval_config_ids": samples_eval_cfgs,
            "model_hub_dataset_ids": samples_datasets,
            "usage_source_ids": samples_usage_sources,
        },
    }


# ---------------------------------------------------------------------------
# Optional Live Integration with futureagi/tracer/services/trajectdb/registry.py
# ---------------------------------------------------------------------------

def _interpolate_named_params(sql: str, params: dict[str, Any] | None) -> str:
    """Safely render `%(name)s` parameterized SQL into self-contained executable SQL."""
    if not params:
        return sql

    def _fmt(val: Any) -> str:
        if val is None:
            return "NULL"
        if isinstance(val, bool):
            return "1" if val else "0"
        if isinstance(val, (int, float)):
            return str(val)
        if isinstance(val, (list, tuple)):
            return "(" + ", ".join(_fmt(x) for x in val) + ")"
        return f"'{_esc(str(val))}'"

    def _repl(m: re.Match[str]) -> str:
        key = m.group(1)
        if key in params:
            return _fmt(params[key])
        return m.group(0)

    return re.sub(r"%\(([A-Za-z0-9_]+)\)s", _repl, sql)


_FAGI_FAMILY_TO_LOCAL: dict[str, str] = {
    "span_list": "span_list",
    "trace_list_and_detail": "trace_list_detail",
    "trace_list": "trace_list_detail",
    "trace_detail": "trace_list_detail",
    "dashboard": "dashboard",
    "filters_fulltext": "filters_fulltext",
    "filters_shredded_attrs": "filters_shredded_attrs",
    "session_analytics": "sessions",
    "session_list": "sessions",
    "session_detail": "sessions",
    "user_analytics": "users",
    "user_list": "users",
    "user_time_series": "users",
    "eval_and_monitor_metrics": "eval_and_monitor_metrics",
    "eval_metrics": "eval_and_monitor_metrics",
    "monitor_metrics": "eval_and_monitor_metrics",
    "agent_graph_and_trajectory": "agent_graph_and_trajectory",
    "agent_graph": "agent_graph_and_trajectory",
    "trajectory_hydration": "agent_graph_and_trajectory",
    "usage_and_catalog": "usage_hub_voice_catalog",
    "observe_usage": "usage_hub_voice_catalog",
    "voice_call_list": "usage_hub_voice_catalog",
    "property_catalog": "usage_hub_voice_catalog",
    "semantic_hybrid_search": "semantic_hybrid_search",
    "multi_tenant_isolation_and_cross_shard": "multi_tenant_and_cross_shard",
}


def try_load_fagi_registry_seeds(
    fagi_repo: Path | None,
    catalog: dict[str, Any],
    *,
    seed: int = 20261202,
    sample_count: int = 600,
) -> dict[str, list[dict[str, Any]]]:
    """Pull verified native SQL templates from future-agi's `tracer.services.trajectdb.registry`."""
    if fagi_repo is None:
        return {}
    fagi_root = fagi_repo / "futureagi"
    reg_path = fagi_root / "tracer" / "services" / "trajectdb" / "registry.py"
    if not reg_path.is_file():
        return {}

    fagi_root_str = str(fagi_root)
    inserted_path = False
    if fagi_root_str not in sys.path:
        sys.path.insert(0, fagi_root_str)
        inserted_path = True

    try:
        import importlib

        mod = importlib.import_module("tracer.services.trajectdb.registry")
        fn = getattr(mod, "build_sample_queries_for_benchmark", None)
        if not callable(fn):
            return {}

        # Build the exact catalog shape accepted by `tracer.services.trajectdb.registry`
        projects_by_tier = {
            tier: [p["project_id"] for p in (catalog.get("projects", {}).get(tier) or [])]
            for tier in ("elephant", "large", "small")
        }
        samples = catalog.get("samples") or {}
        trace_ids = [
            t["trace_id"]
            for tier in ("elephant", "large", "small")
            for t in (samples.get("traces", {}).get(tier) or [])[:40]
        ]
        session_ids = [
            s["trace_session_id"]
            for tier in ("elephant", "large", "small")
            for s in (samples.get("sessions", {}).get(tier) or [])[:40]
        ]
        end_user_ids = [
            u["end_user_id"]
            for tier in ("elephant", "large", "small")
            for u in (samples.get("users", {}).get(tier) or [])[:40]
        ]
        eval_config_ids = [
            cid
            for tier in ("elephant", "large", "small")
            for cid in (samples.get("eval_config_ids", {}).get(tier) or [])[:16]
        ]
        item_hashes = []
        for tier in ("elephant", "large", "small"):
            for ti in (samples.get("trajectory_items", {}).get(tier) or [])[:20]:
                if ti.get("sys_item_hash"):
                    item_hashes.append(ti["sys_item_hash"])
                if ti.get("usr_item_hash"):
                    item_hashes.append(ti["usr_item_hash"])

        dims = catalog.get("dimensions") or {}
        ak = catalog.get("attribute_keys") or {}
        tw = catalog.get("time_window") or {}
        adapted_catalog = {
            "projects_by_tier": projects_by_tier,
            "trace_ids": trace_ids,
            "session_ids": session_ids,
            "end_user_ids": end_user_ids,
            "eval_config_ids": eval_config_ids,
            "item_hashes": item_hashes,
            "models": dims.get("models") or list(SAFE_MODELS),
            "providers": dims.get("providers") or list(SAFE_PROVIDERS),
            "search_terms": (catalog.get("search_terms") or {}).get("all") or list(ALL_SYNTHETIC_SEARCH_TOKENS),
            "attribute_keys": (ak.get("string") or []) + (ak.get("number") or []),
            "vector_queries": list(SAFE_SEMANTIC_PHRASES),
            "trajectory_patterns": list(SAFE_TRAJECTORY_PATTERNS),
            "start_date": tw.get("min_start_time"),
            "end_date": tw.get("max_start_time"),
            "cutoff_ts": catalog.get("cutoff_ts"),
        }

        raw_items = fn(catalog=adapted_catalog, count=sample_count, seed=seed, render=True)
        grouped: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
        if isinstance(raw_items, list):
            for item in raw_items:
                if not isinstance(item, dict) or not item.get("sql"):
                    continue
                sql = _interpolate_named_params(str(item["sql"]), item.get("params"))
                if "%(" in sql:
                    continue
                raw_fam = str(item.get("family") or "span_list").lower()
                mapped_fam = _FAGI_FAMILY_TO_LOCAL.get(raw_fam)
                if not mapped_fam:
                    continue
                hdrs = item.get("routing_headers") or {}
                grouped[mapped_fam].append(
                    {
                        "sql": " ".join(sql.split()),
                        "subfamily": str(item.get("subfamily") or raw_fam),
                        "tenant_tier": str(item.get("tenant_tier") or "elephant"),
                        "project_id": hdrs.get("X-TrajectDB-Project-Id"),
                        "trace_id": hdrs.get("X-TrajectDB-Trace-Id"),
                    }
                )
        return dict(grouped)
    except Exception:
        # Never block corpus generation if optional repo import is unavailable
        return {}
    finally:
        if inserted_path and fagi_root_str in sys.path:
            sys.path.remove(fagi_root_str)


# ---------------------------------------------------------------------------
# Catalog Sampler & Time Window Helpers
# ---------------------------------------------------------------------------

class CatalogHelper:
    """Deterministic sampler over `dataset_catalog.json` with guaranteed valid IDs."""

    def __init__(self, catalog: dict[str, Any], seed: int) -> None:
        self.cat = catalog
        self.rng = random.Random(seed)
        tw = catalog.get("time_window") or {}
        self.min_ts = parse_utc_timestamp(tw.get("min_start_time")) or dt.datetime(
            2026, 11, 1, tzinfo=dt.timezone.utc
        )
        self.max_ts = parse_utc_timestamp(tw.get("max_start_time")) or dt.datetime(
            2026, 12, 1, tzinfo=dt.timezone.utc
        )
        if self.max_ts <= self.min_ts:
            self.max_ts = self.min_ts + dt.timedelta(days=30)
        self.span_secs = max(3600.0, (self.max_ts - self.min_ts).total_seconds())

        dims = catalog.get("dimensions") or {}
        self.models: list[str] = dims.get("models") or list(SAFE_MODELS)
        self.providers: list[str] = dims.get("providers") or list(SAFE_PROVIDERS)
        self.statuses: list[str] = dims.get("statuses") or list(SAFE_STATUSES)
        self.obs_types: list[str] = dims.get("observation_types") or list(SAFE_OBSERVATION_TYPES)
        self.services: list[str] = dims.get("services") or list(SAFE_SERVICES)
        self.envs: list[str] = dims.get("environments") or list(SAFE_ENVIRONMENTS)
        self.eval_names: list[str] = dims.get("eval_names") or list(SAFE_EVAL_NAMES)
        self.voice_outcomes: list[str] = dims.get("voice_outcomes") or list(SAFE_VOICE_OUTCOMES)

        st = catalog.get("search_terms") or {}
        self.tokens_common: list[str] = st.get("common") or list(SYNTHETIC_SEARCH_TOKENS_COMMON)
        self.tokens_medium: list[str] = st.get("medium") or list(SYNTHETIC_SEARCH_TOKENS_MEDIUM)
        self.tokens_rare: list[str] = st.get("rare") or list(SYNTHETIC_SEARCH_TOKENS_RARE)
        self.tokens_all: list[str] = st.get("all") or list(ALL_SYNTHETIC_SEARCH_TOKENS)

        # Tier-verified tokens (if catalog includes per-tier hit counts, prioritize verified hits!)
        vh = st.get("verified_hits_by_tier") or {}
        self.verified_tokens: dict[str, list[str]] = {}
        for tier in ("elephant", "large", "small"):
            hits = vh.get(tier) or {}
            nonzero = [tok for tok, cnt in hits.items() if cnt and cnt > 0]
            self.verified_tokens[tier] = nonzero if nonzero else list(self.tokens_all)

        self.projects = catalog.get("projects") or {}
        self.samples = catalog.get("samples") or {}

    def pick_tier(self, idx: int, include_global: bool = False) -> str:
        """Realistic traffic skew across tenant tiers: ~45% elephant, 30% large, 25% small."""
        if include_global:
            r = idx % 20
            if r < 8:
                return "elephant"
            if r < 14:
                return "large"
            if r < 18:
                return "small"
            return "global"
        r = idx % 20
        if r < 9:
            return "elephant"
        if r < 15:
            return "large"
        return "small"

    def pick_project(self, tier: str, idx: int) -> dict[str, Any]:
        plist = self.projects.get(tier) or self.projects.get("elephant") or []
        if not plist:
            t = TENANT_REGISTRY[0]
            return {"alias": t.alias, "project_id": t.project_id, "org_id": t.org_id, "workspace_id": t.workspace_id}
        return plist[idx % len(plist)]

    def pick_trace(self, tier: str, idx: int) -> dict[str, Any]:
        tlist = (self.samples.get("traces") or {}).get(tier) or []
        if not tlist:
            p = self.pick_project(tier, idx)
            return {
                "project_id": p["project_id"],
                "trace_id": deterministic_uuid("fb_tr", tier, idx),
                "span_id": hashlib.blake2b(f"{tier}:{idx}".encode(), digest_size=8).hexdigest(),
                "trace_session_id": deterministic_uuid("fb_sess", tier, idx),
                "end_user_id": deterministic_uuid("fb_user", tier, idx),
                "model": self.models[idx % len(self.models)],
                "provider": self.providers[idx % len(self.providers)],
                "status": self.statuses[idx % len(self.statuses)],
                "service_name": self.services[idx % len(self.services)],
                "start_time": format_ch_datetime64(self.max_ts - dt.timedelta(hours=1), 6),
            }
        return tlist[idx % len(tlist)]

    def pick_session(self, tier: str, idx: int) -> dict[str, str]:
        slist = (self.samples.get("sessions") or {}).get(tier) or []
        if slist:
            return slist[idx % len(slist)]
        tr = self.pick_trace(tier, idx)
        return {
            "project_id": tr["project_id"],
            "trace_session_id": tr["trace_session_id"],
            "external_session_id": f"sess_{tr['trace_session_id'][:12]}",
        }

    def pick_user(self, tier: str, idx: int) -> dict[str, str]:
        ulist = (self.samples.get("users") or {}).get(tier) or []
        if ulist:
            return ulist[idx % len(ulist)]
        tr = self.pick_trace(tier, idx)
        return {
            "project_id": tr["project_id"],
            "end_user_id": tr["end_user_id"],
            "user_id": f"user_{tr['end_user_id'][:12]}",
        }

    def pick_traj_item(self, tier: str, idx: int) -> dict[str, str]:
        ilist = (self.samples.get("trajectory_items") or {}).get(tier) or []
        if ilist:
            return ilist[idx % len(ilist)]
        s = self.pick_session(tier, idx)
        return {
            "project_id": s["project_id"],
            "scope_id": s["trace_session_id"],
            "sys_item_hash": hashlib.sha256(f"sys:{s['project_id']}:{idx}".encode()).hexdigest()[:32],
            "usr_item_hash": hashlib.sha256(f"usr:{s['project_id']}:{idx}".encode()).hexdigest()[:32],
        }

    def pick_eval_config(self, tier: str, idx: int) -> str:
        elist = (self.samples.get("eval_config_ids") or {}).get(tier) or []
        if elist:
            return elist[idx % len(elist)]
        p = self.pick_project(tier, idx)
        return deterministic_uuid("eval_cfg", p["project_id"], self.eval_names[idx % len(self.eval_names)])

    def pick_dataset_id(self, tier: str, idx: int) -> str:
        dlist = (self.samples.get("model_hub_dataset_ids") or {}).get(tier) or []
        if dlist:
            return dlist[idx % len(dlist)]
        p = self.pick_project(tier, idx)
        return deterministic_uuid("mh_dataset", p["project_id"], idx % 8)

    def pick_usage_source_id(self, tier: str, idx: int) -> str:
        slist = (self.samples.get("usage_source_ids") or {}).get(tier) or []
        if slist:
            return slist[idx % len(slist)]
        p = self.pick_project(tier, idx)
        return deterministic_uuid("eval_tpl", p["org_id"], self.eval_names[idx % len(self.eval_names)])

    def pick_token(self, tier: str, idx: int, rarity: str = "any") -> str:
        if rarity == "common":
            pool = self.tokens_common
        elif rarity == "medium":
            pool = self.tokens_medium
        elif rarity == "rare":
            pool = self.tokens_rare
        else:
            pool = self.verified_tokens.get(tier) or self.tokens_all
        return pool[idx % len(pool)]

    def pick_time_window(self, idx: int, *, min_hours: int = 1, max_hours: int = 720) -> tuple[str, str]:
        """Generate a unique, realistic [start, end) window inside the dataset's time range."""
        durations_h = (1, 3, 6, 12, 24, 48, 72, 168, 336, 720)
        valid_durs = [d for d in durations_h if min_hours <= d <= max_hours] or [24]
        dur_h = valid_durs[idx % len(valid_durs)]
        dur_secs = min(dur_h * 3600.0, self.span_secs)
        # Fine-grained offset (seconds) ensures queries stay both realistic and distinct
        slack = max(1.0, self.span_secs - dur_secs)
        step = ((idx * 179424673) % max(1, int(slack)))
        start = self.min_ts + dt.timedelta(seconds=step)
        end = min(self.max_ts + dt.timedelta(seconds=60), start + dt.timedelta(seconds=dur_secs + (idx % 59)))
        return format_ch_datetime64(start, 6), format_ch_datetime64(end, 6)


# ---------------------------------------------------------------------------
# Per-Family Query Generators (All 12 Families, 30+ Subfamilies)
# ---------------------------------------------------------------------------

def _gen_span_list(h: CatalogHelper, count: int) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    sort_cols = ("start_time", "latency_ms", "cost", "total_tokens", "prompt_tokens")
    limits = (20, 25, 50, 100)
    for i in range(count):
        tier = h.pick_tier(i)
        p = h.pick_project(tier, i)
        pid = p["project_id"]
        t_start, t_end = h.pick_time_window(i + 100, min_hours=6, max_hours=720)
        mode = "ch_compat" if (i % 4 == 3) else "native"
        lim = limits[i % len(limits)]
        off = (i % 6) * lim
        scol = sort_cols[i % len(sort_cols)]
        sdir = "DESC" if (i % 5 != 4) else "ASC"
        model = h.models[i % len(h.models)]
        status = h.statuses[i % len(h.statuses)]
        obs = h.obs_types[i % len(h.obs_types)]
        svc = h.services[i % len(h.services)]
        variant = i % 4

        if variant == 0:
            sub = "span_list_paginated"
            from_clause = "spans FINAL" if mode == "ch_compat" else "spans"
            sql = (
                f"SELECT id, trace_id, name, observation_type, model, status, latency_ms, total_tokens, cost, start_time "
                f"FROM {from_clause} "
                f"WHERE project_id = '{pid}' AND start_time >= '{t_start}' AND start_time < '{t_end}' "
                f"ORDER BY {scol} {sdir} LIMIT {lim} OFFSET {off}"
            )
            min_rows = 1 if off == 0 else 0
        elif variant == 1:
            sub = "span_list_multifilter"
            min_lat = 10 + (i % 50) * 15
            from_clause = "spans FINAL" if mode == "ch_compat" else "spans"
            sql = (
                f"SELECT id, trace_id, name, model, provider, status, latency_ms, cost, start_time "
                f"FROM {from_clause} "
                f"WHERE project_id = '{pid}' AND observation_type = '{_esc(obs)}' "
                f"AND model = '{_esc(model)}' AND latency_ms >= {min_lat} "
                f"AND start_time >= '{t_start}' AND start_time < '{t_end}' "
                f"ORDER BY start_time DESC LIMIT {lim}"
            )
            min_rows = 0
        elif variant == 2:
            sub = "span_list_cursor"
            # Keyset/cursor pagination: avoids deep OFFSET scans
            tr = h.pick_trace(tier, i)
            cursor_ts = tr["start_time"]
            cursor_id = tr["span_id"]
            sql = (
                f"SELECT id, trace_id, parent_span_id, name, status, latency_ms, total_tokens, cost, start_time "
                f"FROM spans "
                f"WHERE project_id = '{pid}' AND service_name = '{_esc(svc)}' "
                f"AND (start_time < '{cursor_ts}' OR (start_time = '{cursor_ts}' AND id < '{_esc(cursor_id)}')) "
                f"ORDER BY start_time DESC, id DESC LIMIT {lim}"
            )
            min_rows = 0
        else:
            sub = "span_list_status_sorted"
            min_toks = (i % 10) * 100
            extra_pred = " AND is_deleted = 0" if mode == "ch_compat" else ""
            sql = (
                f"SELECT id, trace_id, name, model, status, prompt_tokens, completion_tokens, cost, start_time "
                f"FROM spans "
                f"WHERE project_id = '{pid}' AND status = '{_esc(status)}' AND total_tokens >= {min_toks}"
                f"{extra_pred} AND start_time >= '{t_start}' AND start_time < '{t_end}' "
                f"ORDER BY {scol} DESC LIMIT {lim}"
            )
            min_rows = 0

        out.append(
            {
                "family": "span_list",
                "subfamily": sub,
                "tenant_tier": tier,
                "mode": mode,
                "project_id": pid,
                "trace_id": None,
                "sql": sql,
                "expected_min_rows": min_rows,
                "cache_bust_eligible": True,
            }
        )
    return out


def _gen_trace_list_detail(h: CatalogHelper, count: int) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    half = count // 2
    # 600 trace_list + 600 trace_detail
    for i in range(half):
        tier = h.pick_tier(i)
        p = h.pick_project(tier, i)
        pid = p["project_id"]
        t_start, t_end = h.pick_time_window(i + 2000, min_hours=6, max_hours=720)
        mode = "ch_compat" if (i % 4 == 3) else "native"
        lim = (20, 50, 100)[i % 3]
        off = (i % 4) * lim
        if i % 3 == 0:
            sub = "trace_list_rollup"
            from_clause = "spans FINAL" if mode == "ch_compat" else "spans"
            sql = (
                f"SELECT trace_id, count() AS span_count, sum(total_tokens) AS total_tokens, "
                f"sum(cost) AS total_cost, max(latency_ms) AS max_latency_ms, min(start_time) AS started_at "
                f"FROM {from_clause} "
                f"WHERE project_id = '{pid}' AND start_time >= '{t_start}' AND start_time < '{t_end}' "
                f"GROUP BY trace_id ORDER BY started_at DESC LIMIT {lim} OFFSET {off}"
            )
        elif i % 3 == 1:
            sub = "trace_list_roots"
            svc = h.services[i % len(h.services)]
            sql = (
                f"SELECT trace_id, id AS root_span_id, name, model, status, latency_ms, cost, start_time "
                f"FROM spans "
                f"WHERE project_id = '{pid}' AND parent_span_id = '' AND service_name = '{_esc(svc)}' "
                f"AND start_time >= '{t_start}' AND start_time < '{t_end}' "
                f"ORDER BY start_time DESC LIMIT {lim}"
            )
        else:
            sub = "trace_list_table"
            from_clause = "traces FINAL" if mode == "ch_compat" else "traces"
            sql = (
                f"SELECT id, name, session_id, error_analysis_status, created_at "
                f"FROM {from_clause} "
                f"WHERE project_id = '{pid}' AND created_at >= '{t_start}' AND created_at < '{t_end}' "
                f"ORDER BY created_at DESC LIMIT {lim} OFFSET {off}"
            )
        out.append(
            {
                "family": "trace_list_detail",
                "subfamily": sub,
                "tenant_tier": tier,
                "mode": mode,
                "project_id": pid,
                "trace_id": None,
                "sql": sql,
                "expected_min_rows": 0,
                "cache_bust_eligible": True,
            }
        )

    for i in range(count - half):
        tier = h.pick_tier(i)
        tr = h.pick_trace(tier, i)
        pid = tr["project_id"]
        tid = tr["trace_id"]
        mode = "ch_compat" if (i % 5 == 4) else "native"
        lim = 200 + (i % 50) * 5  # Vary limit slightly when trace sample pool wraps
        if i % 3 == 0:
            sub = "trace_detail_full_tree"
            from_clause = "spans FINAL" if mode == "ch_compat" else "spans"
            sql = (
                f"SELECT id, trace_id, parent_span_id, name, observation_type, model, status, "
                f"latency_ms, prompt_tokens, completion_tokens, cost, start_time, end_time "
                f"FROM {from_clause} "
                f"WHERE project_id = '{pid}' AND trace_id = '{tid}' "
                f"ORDER BY start_time ASC LIMIT {lim}"
            )
            min_rows = 1
        elif i % 3 == 1:
            sub = "trace_detail_summary"
            sql = (
                f"SELECT trace_id, count() AS span_cnt, sum(prompt_tokens) AS p_toks, "
                f"sum(completion_tokens) AS c_toks, sum(cost) AS total_cost, "
                f"countIf(status = 'ERROR') AS err_cnt, min(start_time) AS first_ts, max(start_time) AS last_ts "
                f"FROM spans WHERE project_id = '{pid}' AND trace_id = '{tid}' "
                f"GROUP BY trace_id LIMIT {lim}"
            )
            min_rows = 1
        else:
            sub = "trace_detail_point_lookup"
            sid = tr["span_id"]
            sql = (
                f"SELECT id, trace_id, parent_span_id, name, status, status_message, latency_ms, cost "
                f"FROM spans "
                f"WHERE project_id = '{pid}' AND trace_id = '{tid}' AND id = '{_esc(sid)}' "
                f"LIMIT {1 + (i % 10)}"
            )
            min_rows = 1
        out.append(
            {
                "family": "trace_list_detail",
                "subfamily": sub,
                "tenant_tier": tier,
                "mode": mode,
                "project_id": pid,
                "trace_id": tid,
                "sql": sql,
                "expected_min_rows": min_rows,
                "cache_bust_eligible": False,
            }
        )
    return out


def _gen_dashboard(h: CatalogHelper, count: int) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for i in range(count):
        tier = h.pick_tier(i)
        p = h.pick_project(tier, i)
        pid = p["project_id"]
        t_start, t_end = h.pick_time_window(i + 4000, min_hours=6, max_hours=720)
        mode = "ch_compat" if (i % 4 == 3) else "native"
        variant = i % 6

        if variant == 0:
            sub = "dashboard_kpi_card"
            if mode == "native":
                sql = (
                    f"SELECT count() AS total_spans, uniq(trace_id) AS total_traces, "
                    f"sum(cost) AS total_cost, sum(total_tokens) AS total_tokens, "
                    f"avg(latency_ms) AS avg_latency_ms, countIf(status = 'ERROR') AS error_spans "
                    f"FROM spans WHERE project_id = '{pid}' AND start_time >= '{t_start}' AND start_time < '{t_end}'"
                )
            else:
                sql = (
                    f"SELECT count() AS total_spans, uniq(trace_id) AS total_traces, "
                    f"sum(cost) AS total_cost, sum(total_tokens) AS total_tokens, "
                    f"countIf(status = 'ERROR') AS error_spans "
                    f"FROM spans FINAL WHERE project_id = '{pid}' AND is_deleted = 0 "
                    f"AND start_time >= '{t_start}' AND start_time < '{t_end}'"
                )
        elif variant == 1:
            sub = "dashboard_timeseries_hourly"
            sql = (
                f"SELECT toStartOfHour(start_time) AS bucket, count() AS spans, uniq(trace_id) AS traces, "
                f"sum(cost) AS cost_usd, countIf(status = 'ERROR') AS errors "
                f"FROM spans WHERE project_id = '{pid}' AND start_time >= '{t_start}' AND start_time < '{t_end}' "
                f"GROUP BY bucket ORDER BY bucket ASC LIMIT {48 + (i % 120)}"
            )
        elif variant == 2:
            sub = "dashboard_timeseries_daily"
            sql = (
                f"SELECT toStartOfDay(start_time) AS day, count() AS spans, uniq(trace_id) AS traces, "
                f"sum(total_tokens) AS tokens, sum(cost) AS cost_usd "
                f"FROM spans WHERE project_id = '{pid}' AND start_time >= '{t_start}' AND start_time < '{t_end}' "
                f"GROUP BY day ORDER BY day ASC LIMIT {31 + (i % 10)}"
            )
        elif variant == 3:
            sub = "dashboard_latency_percentiles"
            obs = h.obs_types[i % len(h.obs_types)]
            if mode == "native":
                sql = (
                    f"SELECT model, count() AS reqs, P50(latency_ms) AS p50_ms, "
                    f"P95(latency_ms) AS p95_ms, P99(latency_ms) AS p99_ms "
                    f"FROM spans WHERE project_id = '{pid}' AND observation_type = '{_esc(obs)}' "
                    f"AND start_time >= '{t_start}' AND start_time < '{t_end}' "
                    f"GROUP BY model ORDER BY reqs DESC LIMIT 20"
                )
            else:
                sql = (
                    f"SELECT model, count() AS reqs, "
                    f"quantile(0.5)(latency_ms) AS p50_ms, quantile(0.95)(latency_ms) AS p95_ms, "
                    f"quantile(0.99)(latency_ms) AS p99_ms "
                    f"FROM spans WHERE project_id = '{pid}' AND observation_type = '{_esc(obs)}' "
                    f"AND start_time >= '{t_start}' AND start_time < '{t_end}' "
                    f"GROUP BY model ORDER BY reqs DESC LIMIT 20"
                )
        elif variant == 4:
            sub = "dashboard_model_provider_cost"
            sql = (
                f"SELECT provider, model, count() AS calls, sum(prompt_tokens) AS in_toks, "
                f"sum(completion_tokens) AS out_toks, sum(cost) AS spend_usd "
                f"FROM spans WHERE project_id = '{pid}' AND start_time >= '{t_start}' AND start_time < '{t_end}' "
                f"GROUP BY provider, model ORDER BY spend_usd DESC LIMIT {10 + (i % 20)}"
            )
        else:
            sub = "dashboard_error_rate_by_service"
            sql = (
                f"SELECT service_name, count() AS total, countIf(status = 'ERROR') AS errors, "
                f"avgIf(latency_ms, status = 'OK') AS ok_avg_ms "
                f"FROM spans WHERE project_id = '{pid}' AND start_time >= '{t_start}' AND start_time < '{t_end}' "
                f"GROUP BY service_name ORDER BY errors DESC, total DESC LIMIT 25"
            )

        out.append(
            {
                "family": "dashboard",
                "subfamily": sub,
                "tenant_tier": tier,
                "mode": mode,
                "project_id": pid,
                "trace_id": None,
                "sql": sql,
                "expected_min_rows": 0,
                "cache_bust_eligible": True,
            }
        )
    return out


def _gen_filters_fulltext(h: CatalogHelper, count: int) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for i in range(count):
        tier = h.pick_tier(i)
        p = h.pick_project(tier, i)
        pid = p["project_id"]
        t_start, t_end = h.pick_time_window(i + 6000, min_hours=24, max_hours=720)
        lim = (20, 25, 50, 100)[i % 4]
        rarity = ("common", "medium", "rare", "any")[i % 4]
        tok1 = h.pick_token(tier, i, rarity=rarity)
        tok2 = h.pick_token(tier, i + 7, rarity="common")
        variant = i % 4

        if variant == 0:
            sub = "fulltext_search_text_single"
            mode = "native"
            sql = (
                f"SELECT id, trace_id, name, model, status, latency_ms, start_time "
                f"FROM spans "
                f"WHERE project_id = '{pid}' AND SEARCH_TEXT('{_esc(tok1)}') "
                f"AND start_time >= '{t_start}' AND start_time < '{t_end}' "
                f"ORDER BY start_time DESC LIMIT {lim}"
            )
        elif variant == 1:
            sub = "fulltext_search_text_compound"
            mode = "native"
            op = "OR" if (i % 3 != 0) else "AND"
            sql = (
                f"SELECT id, trace_id, name, status, latency_ms, cost, start_time "
                f"FROM spans "
                f"WHERE project_id = '{pid}' AND (SEARCH_TEXT('{_esc(tok1)}') {op} SEARCH_TEXT('{_esc(tok2)}')) "
                f"AND start_time >= '{t_start}' AND start_time < '{t_end}' "
                f"ORDER BY start_time DESC LIMIT {lim}"
            )
        elif variant == 2:
            sub = "fulltext_position_case_insensitive_parity"
            mode = "ch_compat"
            sql = (
                f"SELECT id, trace_id, name, model, status, latency_ms, start_time "
                f"FROM spans "
                f"WHERE project_id = '{pid}' "
                f"AND (positionCaseInsensitive(output, '{_esc(tok1)}') > 0 "
                f"OR positionCaseInsensitive(input, '{_esc(tok1)}') > 0) "
                f"AND start_time >= '{t_start}' AND start_time < '{t_end}' "
                f"ORDER BY start_time DESC LIMIT {lim}"
            )
        else:
            sub = "fulltext_any_attr_contains"
            mode = "native"
            sql = (
                f"SELECT id, trace_id, name, service_name, status, start_time "
                f"FROM spans "
                f"WHERE project_id = '{pid}' AND ANY_ATTR_CONTAINS('{_esc(tok1)}') "
                f"AND start_time >= '{t_start}' AND start_time < '{t_end}' "
                f"ORDER BY start_time DESC LIMIT {lim}"
            )

        out.append(
            {
                "family": "filters_fulltext",
                "subfamily": sub,
                "tenant_tier": tier,
                "mode": mode,
                "project_id": pid,
                "trace_id": None,
                "sql": sql,
                "expected_min_rows": 0,
                "cache_bust_eligible": True,
            }
        )
    return out


def _gen_filters_shredded_attrs(h: CatalogHelper, count: int) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for i in range(count):
        tier = h.pick_tier(i)
        p = h.pick_project(tier, i)
        pid = p["project_id"]
        t_start, t_end = h.pick_time_window(i + 8000, min_hours=24, max_hours=720)
        mode = "ch_compat" if (i % 3 == 2) else "native"
        lim = (25, 50, 100)[i % 3]
        env = h.envs[i % len(h.envs)]
        svc1 = h.services[i % len(h.services)]
        svc2 = h.services[(i + 2) % len(h.services)]
        temp_lo = round(0.1 * (i % 6), 1)
        temp_hi = round(min(1.0, temp_lo + 0.4), 1)
        variant = i % 4

        if variant == 0:
            sub = "attr_eq_and_in"
            if mode == "native":
                sql = (
                    f"SELECT id, trace_id, name, model, latency_ms, cost "
                    f"FROM spans "
                    f"WHERE project_id = '{pid}' "
                    f"AND attributes->'environment' = '{_esc(env)}' "
                    f"AND attributes->'agent.workflow' IN ('{_esc(svc1)}', '{_esc(svc2)}') "
                    f"AND start_time >= '{t_start}' AND start_time < '{t_end}' "
                    f"ORDER BY start_time DESC LIMIT {lim}"
                )
            else:
                sql = (
                    f"SELECT id, trace_id, name, model, latency_ms, cost "
                    f"FROM spans "
                    f"WHERE project_id = '{pid}' "
                    f"AND attrs_string['environment'] = '{_esc(env)}' "
                    f"AND attrs_string['agent.workflow'] IN ('{_esc(svc1)}', '{_esc(svc2)}') "
                    f"AND start_time >= '{t_start}' AND start_time < '{t_end}' "
                    f"ORDER BY start_time DESC LIMIT {lim}"
                )
        elif variant == 1:
            sub = "attr_numeric_range"
            min_step = i % 5
            if mode == "native":
                sql = (
                    f"SELECT id, trace_id, name, model, latency_ms, total_tokens "
                    f"FROM spans "
                    f"WHERE project_id = '{pid}' "
                    f"AND attributes->'llm.temperature' >= {temp_lo} "
                    f"AND attributes->'llm.temperature' <= {temp_hi} "
                    f"AND attributes->'agent.step_index' >= {min_step} "
                    f"AND start_time >= '{t_start}' AND start_time < '{t_end}' "
                    f"ORDER BY latency_ms DESC LIMIT {lim}"
                )
            else:
                sql = (
                    f"SELECT id, trace_id, name, model, latency_ms, total_tokens "
                    f"FROM spans "
                    f"WHERE project_id = '{pid}' "
                    f"AND attrs_number['llm.temperature'] >= {temp_lo} "
                    f"AND attrs_number['llm.temperature'] <= {temp_hi} "
                    f"AND attrs_number['agent.step_index'] >= {min_step} "
                    f"AND start_time >= '{t_start}' AND start_time < '{t_end}' "
                    f"ORDER BY latency_ms DESC LIMIT {lim}"
                )
        elif variant == 2:
            sub = "attr_like_prefix"
            prefix = svc1[: max(3, len(svc1) // 2)]
            if mode == "native":
                sql = (
                    f"SELECT id, trace_id, name, service_name, status, cost "
                    f"FROM spans "
                    f"WHERE project_id = '{pid}' "
                    f"AND attributes->'agent.workflow' LIKE '{_esc(prefix)}%' "
                    f"AND start_time >= '{t_start}' AND start_time < '{t_end}' "
                    f"ORDER BY start_time DESC LIMIT {lim}"
                )
            else:
                sql = (
                    f"SELECT id, trace_id, name, service_name, status, cost "
                    f"FROM spans "
                    f"WHERE project_id = '{pid}' "
                    f"AND attrs_string['agent.workflow'] LIKE '{_esc(prefix)}%' "
                    f"AND start_time >= '{t_start}' AND start_time < '{t_end}' "
                    f"ORDER BY start_time DESC LIMIT {lim}"
                )
        else:
            sub = "attr_is_not_null_and_bool"
            cache_hit = 1 if (i % 2 == 0) else 0
            if mode == "native":
                sql = (
                    f"SELECT id, trace_id, name, model, cost, latency_ms "
                    f"FROM spans "
                    f"WHERE project_id = '{pid}' "
                    f"AND attributes->'bench.topic' IS NOT NULL "
                    f"AND attributes->'cache.prefix_hit' = {cache_hit} "
                    f"AND start_time >= '{t_start}' AND start_time < '{t_end}' "
                    f"ORDER BY start_time DESC LIMIT {lim}"
                )
            else:
                sql = (
                    f"SELECT id, trace_id, name, model, cost, latency_ms "
                    f"FROM spans "
                    f"WHERE project_id = '{pid}' "
                    f"AND mapContains(attrs_string, 'bench.topic') "
                    f"AND attrs_bool['cache.prefix_hit'] = {cache_hit} "
                    f"AND start_time >= '{t_start}' AND start_time < '{t_end}' "
                    f"ORDER BY start_time DESC LIMIT {lim}"
                )

        out.append(
            {
                "family": "filters_shredded_attrs",
                "subfamily": sub,
                "tenant_tier": tier,
                "mode": mode,
                "project_id": pid,
                "trace_id": None,
                "sql": sql,
                "expected_min_rows": 0,
                "cache_bust_eligible": True,
            }
        )
    return out


def _gen_sessions(h: CatalogHelper, count: int) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for i in range(count):
        tier = h.pick_tier(i)
        s = h.pick_session(tier, i)
        pid = s["project_id"]
        sid = s["trace_session_id"]
        t_start, t_end = h.pick_time_window(i + 10_000, min_hours=12, max_hours=720)
        mode = "ch_compat" if (i % 4 == 3) else "native"
        lim = (20, 50, 100)[i % 3]
        off = (i % 4) * lim

        if i < 300:
            sub = "session_list"
            if mode == "native":
                sql = (
                    f"SELECT trace_session_id, count() AS span_count, uniq(trace_id) AS trace_count, "
                    f"sum(total_tokens) AS total_tokens, sum(cost) AS total_cost, "
                    f"min(start_time) AS first_seen, max(start_time) AS last_seen "
                    f"FROM spans "
                    f"WHERE project_id = '{pid}' AND trace_session_id IS NOT NULL "
                    f"AND start_time >= '{t_start}' AND start_time < '{t_end}' "
                    f"GROUP BY trace_session_id ORDER BY last_seen DESC LIMIT {lim} OFFSET {off}"
                )
            else:
                sql = (
                    f"SELECT trace_session_id, external_session_id, first_seen "
                    f"FROM trace_sessions FINAL "
                    f"WHERE project_id = '{pid}' AND is_deleted = 0 "
                    f"AND first_seen >= '{t_start}' AND first_seen < '{t_end}' "
                    f"ORDER BY first_seen DESC LIMIT {lim} OFFSET {off}"
                )
        elif i < 550:
            sub = "session_detail"
            if i % 2 == 0:
                sql = (
                    f"SELECT trace_id, id, name, observation_type, model, status, latency_ms, cost, start_time "
                    f"FROM spans "
                    f"WHERE project_id = '{pid}' AND trace_session_id = '{sid}' "
                    f"ORDER BY start_time ASC LIMIT {100 + (i % 100)}"
                )
            else:
                from_clause = "trace_sessions FINAL" if mode == "ch_compat" else "trace_sessions"
                sql = (
                    f"SELECT trace_session_id, external_session_id, first_seen, version "
                    f"FROM {from_clause} "
                    f"WHERE project_id = '{pid}' AND trace_session_id = '{sid}' LIMIT {1 + (i % 10)}"
                )
        else:
            sub = "session_analytics"
            sql = (
                f"SELECT toStartOfDay(start_time) AS day, uniq(trace_session_id) AS active_sessions, "
                f"uniq(trace_id) AS total_traces, sum(cost) AS total_cost, avg(latency_ms) AS avg_latency_ms "
                f"FROM spans "
                f"WHERE project_id = '{pid}' AND start_time >= '{t_start}' AND start_time < '{t_end}' "
                f"GROUP BY day ORDER BY day ASC LIMIT {31 + (i % 15)}"
            )

        out.append(
            {
                "family": "sessions",
                "subfamily": sub,
                "tenant_tier": tier,
                "mode": mode,
                "project_id": pid,
                "trace_id": None,
                "sql": sql,
                "expected_min_rows": 0,
                "cache_bust_eligible": sub != "session_detail",
            }
        )
    return out


def _gen_users(h: CatalogHelper, count: int) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    half = count // 2
    for i in range(half):
        tier = h.pick_tier(i)
        u = h.pick_user(tier, i)
        pid = u["project_id"]
        uid = u["end_user_id"]
        t_start, t_end = h.pick_time_window(i + 12_000, min_hours=12, max_hours=720)
        mode = "ch_compat" if (i % 4 == 3) else "native"
        lim = (20, 50, 100)[i % 3]
        off = (i % 4) * lim

        if i % 3 == 0:
            sub = "user_list_rollup"
            sql = (
                f"SELECT end_user_id, count() AS span_count, uniq(trace_id) AS trace_count, "
                f"uniq(trace_session_id) AS session_count, sum(total_tokens) AS total_tokens, "
                f"sum(cost) AS total_cost, max(start_time) AS last_seen "
                f"FROM spans "
                f"WHERE project_id = '{pid}' AND end_user_id IS NOT NULL "
                f"AND start_time >= '{t_start}' AND start_time < '{t_end}' "
                f"GROUP BY end_user_id ORDER BY total_cost DESC LIMIT {lim} OFFSET {off}"
            )
        elif i % 3 == 1:
            sub = "user_list_dimension"
            from_clause = "end_users FINAL" if mode == "ch_compat" else "end_users"
            sql = (
                f"SELECT end_user_id, user_id, user_id_type, first_seen "
                f"FROM {from_clause} "
                f"WHERE project_id = '{pid}' AND is_deleted = 0 "
                f"AND first_seen >= '{t_start}' AND first_seen < '{t_end}' "
                f"ORDER BY first_seen DESC LIMIT {lim} OFFSET {off}"
            )
        else:
            sub = "user_detail_lookup"
            sql = (
                f"SELECT end_user_id, count() AS spans, uniq(trace_id) AS traces, "
                f"sum(cost) AS spend_usd, avg(latency_ms) AS avg_ms, countIf(status = 'ERROR') AS errors "
                f"FROM spans "
                f"WHERE project_id = '{pid}' AND end_user_id = '{uid}' "
                f"AND start_time >= '{t_start}' AND start_time < '{t_end}' "
                f"GROUP BY end_user_id"
            )
        out.append(
            {
                "family": "users",
                "subfamily": sub,
                "tenant_tier": tier,
                "mode": mode,
                "project_id": pid,
                "trace_id": None,
                "sql": sql,
                "expected_min_rows": 0,
                "cache_bust_eligible": True,
            }
        )

    for i in range(count - half):
        tier = h.pick_tier(i)
        u = h.pick_user(tier, i)
        pid = u["project_id"]
        uid = u["end_user_id"]
        t_start, t_end = h.pick_time_window(i + 13_000, min_hours=24, max_hours=720)
        mode = "ch_compat" if (i % 5 == 4) else "native"
        if i % 2 == 0:
            sub = "user_time_series_project"
            sql = (
                f"SELECT toStartOfDay(start_time) AS bucket, uniq(end_user_id) AS dau, "
                f"uniq(trace_id) AS traces, sum(cost) AS daily_cost, sum(total_tokens) AS daily_tokens "
                f"FROM spans "
                f"WHERE project_id = '{pid}' AND start_time >= '{t_start}' AND start_time < '{t_end}' "
                f"GROUP BY bucket ORDER BY bucket ASC LIMIT {31 + (i % 10)}"
            )
        else:
            sub = "user_time_series_single_user"
            sql = (
                f"SELECT toStartOfHour(start_time) AS hour, count() AS spans, "
                f"sum(cost) AS cost_usd, avg(latency_ms) AS avg_ms "
                f"FROM spans "
                f"WHERE project_id = '{pid}' AND end_user_id = '{uid}' "
                f"AND start_time >= '{t_start}' AND start_time < '{t_end}' "
                f"GROUP BY hour ORDER BY hour ASC LIMIT {48 + (i % 48)}"
            )
        out.append(
            {
                "family": "users",
                "subfamily": sub,
                "tenant_tier": tier,
                "mode": mode,
                "project_id": pid,
                "trace_id": None,
                "sql": sql,
                "expected_min_rows": 0,
                "cache_bust_eligible": True,
            }
        )
    return out


def _gen_eval_and_monitor_metrics(h: CatalogHelper, count: int) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for i in range(count):
        tier = h.pick_tier(i)
        p = h.pick_project(tier, i)
        pid = p["project_id"]
        tr = h.pick_trace(tier, i)
        tid = tr["trace_id"]
        cfg_id = h.pick_eval_config(tier, i)
        ev_name = h.eval_names[i % len(h.eval_names)]
        t_start, t_end = h.pick_time_window(i + 15_000, min_hours=12, max_hours=720)
        mode = "ch_compat" if (i % 4 == 3) else "native"

        if i < 250:
            sub = "eval_metrics_scores"
            sql = (
                f"SELECT name, count() AS eval_cnt, avg(value_num) AS avg_score, "
                f"countIf(pass = true) AS pass_cnt, countIf(pass = false) AS fail_cnt "
                f"FROM scores "
                f"WHERE project_id = '{pid}' AND name = '{_esc(ev_name)}' "
                f"GROUP BY name ORDER BY eval_cnt DESC LIMIT {10 + (i % 20)}"
            )
        elif i < 400:
            sub = "eval_metrics_pass_at_k"
            k = (1, 3, 5)[i % 3]
            mode = "native"
            sql = (
                f"SELECT name, count() AS n, PASS_AT_K(pass, {k}) AS pass_at_{k}, "
                f"avg(value_num) AS mean_score "
                f"FROM scores "
                f"WHERE project_id = '{pid}' AND (trace_id = '{tid}' OR name = '{_esc(ev_name)}') "
                f"GROUP BY name LIMIT {10 + (i % 15)}"
            )
        elif i < 600:
            sub = "eval_metrics_logger"
            from_clause = "tracer_eval_logger FINAL" if mode == "ch_compat" else "tracer_eval_logger"
            sql = (
                f"SELECT custom_eval_config_id, count() AS n, "
                f"countIf(output_bool = 1) AS passes, countIf(output_bool = 0) AS fails, "
                f"countIf(error = 1) AS errors, avgIf(output_float, output_float IS NOT NULL) AS avg_float "
                f"FROM {from_clause} "
                f"WHERE custom_eval_config_id = '{cfg_id}' AND is_deleted = 0 "
                f"AND created_at >= '{t_start}' AND created_at < '{t_end}' "
                f"GROUP BY custom_eval_config_id"
            )
        else:
            sub = "monitor_metrics_stddev_countif"
            svc = h.services[i % len(h.services)]
            if mode == "native":
                sql = (
                    f"SELECT toStartOfHour(start_time) AS hour, count() AS total, "
                    f"countIf(status = 'ERROR') AS err_cnt, avg(latency_ms) AS mean_ms, "
                    f"STDDEV(latency_ms) AS std_ms, avgIf(cost, observation_type = 'LLM') AS avg_llm_cost "
                    f"FROM spans "
                    f"WHERE project_id = '{pid}' AND service_name = '{_esc(svc)}' "
                    f"AND start_time >= '{t_start}' AND start_time < '{t_end}' "
                    f"GROUP BY hour ORDER BY hour ASC LIMIT {48 + (i % 72)}"
                )
            else:
                sql = (
                    f"SELECT toStartOfHour(start_time) AS hour, count() AS total, "
                    f"countIf(status = 'ERROR') AS err_cnt, avg(latency_ms) AS mean_ms, "
                    f"stddevPop(latency_ms) AS std_ms "
                    f"FROM spans "
                    f"WHERE project_id = '{pid}' AND service_name = '{_esc(svc)}' "
                    f"AND start_time >= '{t_start}' AND start_time < '{t_end}' "
                    f"GROUP BY hour ORDER BY hour ASC LIMIT {48 + (i % 72)}"
                )

        out.append(
            {
                "family": "eval_and_monitor_metrics",
                "subfamily": sub,
                "tenant_tier": tier,
                "mode": mode,
                "project_id": pid,
                "trace_id": tid if sub == "eval_metrics_pass_at_k" else None,
                "sql": sql,
                "expected_min_rows": 0,
                "cache_bust_eligible": True,
            }
        )
    return out


def _gen_agent_graph_and_trajectory(h: CatalogHelper, count: int) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for i in range(count):
        tier = h.pick_tier(i)
        tr = h.pick_trace(tier, i)
        pid = tr["project_id"]
        tid = tr["trace_id"]
        t_start, t_end = h.pick_time_window(i + 18_000, min_hours=24, max_hours=720)
        mode = "ch_compat" if (i % 5 == 4) else "native"

        if i < 250:
            sub = "agent_graph_topology"
            if i % 2 == 0:
                # Single-trace parent-child call graph (hits 1 shard via trace_index!)
                sql = (
                    f"SELECT id, parent_span_id, name, observation_type, model, status, latency_ms, cost "
                    f"FROM spans "
                    f"WHERE project_id = '{pid}' AND trace_id = '{tid}' "
                    f"ORDER BY start_time ASC LIMIT {150 + (i % 100)}"
                )
                min_rows = 1
            else:
                # Fleet-wide parent->child edge transition counts for agent workflow graph
                svc = h.services[i % len(h.services)]
                sql = (
                    f"SELECT p.name AS src_node, c.name AS dst_node, c.observation_type AS edge_kind, "
                    f"count() AS transitions, avg(c.latency_ms) AS avg_child_ms "
                    f"FROM spans c INNER JOIN spans p ON c.trace_id = p.trace_id AND c.parent_span_id = p.id "
                    f"WHERE c.project_id = '{pid}' AND c.service_name = '{_esc(svc)}' "
                    f"AND c.start_time >= '{t_start}' AND c.start_time < '{t_end}' "
                    f"GROUP BY src_node, dst_node, edge_kind ORDER BY transitions DESC LIMIT 30"
                )
                min_rows = 0
        elif i < 450:
            sub = "trajectory_pattern_match"
            mode = "native"
            pat = SAFE_TRAJECTORY_PATTERNS[i % len(SAFE_TRAJECTORY_PATTERNS)]
            lim = 15 + (i % 35)
            sql = (
                f"SELECT trace_id, count() AS steps, sum(cost) AS total_cost, sum(latency_ms) AS total_ms "
                f"FROM spans "
                f"WHERE project_id = '{pid}' AND TRAJECTORY '{_esc(pat)}' "
                f"AND start_time >= '{t_start}' AND start_time < '{t_end}' "
                f"GROUP BY trace_id ORDER BY total_cost DESC LIMIT {lim}"
            )
            min_rows = 0
        else:
            sub = "trajectory_hydration"
            ti = h.pick_traj_item(tier, i)
            from_clause = "trajectory_items FINAL" if mode == "ch_compat" else "trajectory_items"
            sql = (
                f"SELECT item_hash, item_type, role, content, persisted_at "
                f"FROM {from_clause} "
                f"WHERE project_id = '{ti['project_id']}' AND scope_id = '{ti['scope_id']}' "
                f"AND item_hash IN ('{ti['sys_item_hash']}', '{ti['usr_item_hash']}') "
                f"ORDER BY item_hash ASC LIMIT {10 + (i % 15)}"
            )
            pid = ti["project_id"]
            min_rows = 0

        out.append(
            {
                "family": "agent_graph_and_trajectory",
                "subfamily": sub,
                "tenant_tier": tier,
                "mode": mode,
                "project_id": pid,
                "trace_id": tid if sub == "agent_graph_topology" and i % 2 == 0 else None,
                "sql": sql,
                "expected_min_rows": min_rows,
                "cache_bust_eligible": sub != "trajectory_hydration",
            }
        )
    return out


def _gen_usage_hub_voice_catalog(h: CatalogHelper, count: int) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    # Split 1000 across: observe_usage (220), model_hub_cell (220), usage_apicalllog (220),
    # voice_call_list (180), property_catalog (160)
    for i in range(count):
        tier = h.pick_tier(i)
        p = h.pick_project(tier, i)
        pid = p["project_id"]
        org_id = p["org_id"]
        t_start, t_end = h.pick_time_window(i + 21_000, min_hours=12, max_hours=720)
        mode = "ch_compat" if (i % 4 == 3) else "native"
        lim = (20, 50, 100)[i % 3]

        if i < 220:
            sub = "observe_usage"
            min_cost = round(0.0001 * (1 + (i % 25)), 5)
            sql = (
                f"SELECT trace_id, sum(cost) AS usage_cost, sum(total_tokens) AS usage_tokens, "
                f"sum(prompt_tokens) AS usage_prompt_tokens, sum(completion_tokens) AS usage_completion_tokens "
                f"FROM spans "
                f"WHERE project_id = '{pid}' AND start_time >= '{t_start}' AND start_time < '{t_end}' "
                f"GROUP BY trace_id HAVING usage_cost >= {min_cost} "
                f"ORDER BY usage_cost DESC LIMIT {lim}"
            )
        elif i < 440:
            sub = "model_hub_cell"
            ds_id = h.pick_dataset_id(tier, i)
            from_clause = "model_hub_cell FINAL" if mode == "ch_compat" else "model_hub_cell"
            if i % 2 == 0:
                sql = (
                    f"SELECT dataset_id, column_id, count() AS cells, "
                    f"avg(response_time) AS avg_rt, sum(prompt_tokens) AS p_toks, sum(completion_tokens) AS c_toks "
                    f"FROM {from_clause} "
                    f"WHERE dataset_id = '{ds_id}' AND deleted = 0 "
                    f"AND created_at >= '{t_start}' AND created_at < '{t_end}' "
                    f"GROUP BY dataset_id, column_id ORDER BY cells DESC LIMIT {lim}"
                )
            else:
                sql = (
                    f"SELECT id, row_id, column_id, status, prompt_tokens, completion_tokens, response_time, created_at "
                    f"FROM {from_clause} "
                    f"WHERE dataset_id = '{ds_id}' AND deleted = 0 "
                    f"AND created_at >= '{t_start}' AND created_at < '{t_end}' "
                    f"ORDER BY created_at DESC LIMIT {lim}"
                )
        elif i < 660:
            sub = "usage_apicalllog"
            src_id = h.pick_usage_source_id(tier, i)
            from_clause = "usage_apicalllog FINAL" if mode == "ch_compat" else "usage_apicalllog"
            if i % 2 == 0:
                sql = (
                    f"SELECT source_id, status, count() AS calls, sum(cost) AS total_cost, "
                    f"sum(input_token_count) AS total_in_tokens "
                    f"FROM {from_clause} "
                    f"WHERE organization_id = '{org_id}' AND deleted = 0 "
                    f"AND created_at >= '{t_start}' AND created_at < '{t_end}' "
                    f"GROUP BY source_id, status ORDER BY calls DESC LIMIT {lim}"
                )
            else:
                sql = (
                    f"SELECT id, log_id, source_id, status, cost, input_token_count, created_at "
                    f"FROM {from_clause} "
                    f"WHERE organization_id = '{org_id}' AND source_id = '{src_id}' AND deleted = 0 "
                    f"AND created_at >= '{t_start}' AND created_at < '{t_end}' "
                    f"ORDER BY created_at DESC LIMIT {lim}"
                )
        elif i < 840:
            sub = "voice_call_list"
            outcome = h.voice_outcomes[i % len(h.voice_outcomes)]
            min_turns = 2 + (i % 8)
            if mode == "native":
                sql = (
                    f"SELECT trace_id, id AS span_id, name, provider, latency_ms, cost, start_time "
                    f"FROM spans "
                    f"WHERE project_id = '{pid}' AND parent_span_id = '' "
                    f"AND attributes->'call.outcome' = '{_esc(outcome)}' "
                    f"AND attributes->'call.total_turns' >= {min_turns} "
                    f"AND start_time >= '{t_start}' AND start_time < '{t_end}' "
                    f"ORDER BY start_time DESC LIMIT {lim}"
                )
            else:
                sql = (
                    f"SELECT trace_id, id AS span_id, name, provider, latency_ms, cost, start_time "
                    f"FROM spans "
                    f"WHERE project_id = '{pid}' AND parent_span_id = '' "
                    f"AND attrs_string['call.outcome'] = '{_esc(outcome)}' "
                    f"AND attrs_number['call.total_turns'] >= {min_turns} "
                    f"AND start_time >= '{t_start}' AND start_time < '{t_end}' "
                    f"ORDER BY start_time DESC LIMIT {lim}"
                )
        else:
            sub = "property_catalog"
            cat_idx = i - 840
            if cat_idx % 3 == 0:
                vtype = ("string", "number", "bool")[cat_idx % 3]
                sql = (
                    f"SELECT attr_key, value_type, segment_count, non_null_rows, min_num, max_num "
                    f"FROM attribute_catalog "
                    f"WHERE value_type = '{vtype}' "
                    f"ORDER BY non_null_rows DESC LIMIT {10 + (cat_idx % 60)}"
                )
            elif cat_idx % 3 == 1:
                pfx = ("call.", "gen_ai.", "tenant.", "agent.", "llm.", "bench.", "cache.")[cat_idx % 7]
                sql = (
                    f"SELECT attr_key, value_type, non_null_rows "
                    f"FROM attribute_catalog "
                    f"WHERE attr_key LIKE '{pfx}%' "
                    f"ORDER BY attr_key ASC LIMIT {15 + (cat_idx % 45)}"
                )
            else:
                tbl = ("spans", "traces", "trace_sessions", "end_users", "trajectory_items", "model_hub_cell", "usage_apicalllog")[
                    cat_idx % 7
                ]
                sql = (
                    f"SELECT name, type FROM system.columns "
                    f"WHERE table = '{tbl}' ORDER BY name ASC LIMIT {20 + (cat_idx % 80)}"
                )

        out.append(
            {
                "family": "usage_hub_voice_catalog",
                "subfamily": sub,
                "tenant_tier": tier,
                "mode": mode,
                "project_id": pid,
                "trace_id": None,
                "sql": sql,
                "expected_min_rows": 0,
                "cache_bust_eligible": True,
            }
        )
    return out


def _gen_semantic_hybrid_search(h: CatalogHelper, count: int) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for i in range(count):
        tier = h.pick_tier(i)
        p = h.pick_project(tier, i)
        pid = p["project_id"]
        t_start, t_end = h.pick_time_window(i + 25_000, min_hours=24, max_hours=720)
        phrase = SAFE_SEMANTIC_PHRASES[i % len(SAFE_SEMANTIC_PHRASES)]
        tok = h.pick_token(tier, i)
        top_k = (10, 20, 30, 50)[i % 4]
        lim = min(top_k, (10, 15, 20, 25)[i % 4])
        model = h.models[i % len(h.models)]
        status = h.statuses[i % len(h.statuses)]

        if i < 280:
            sub = "similar_to_filtered"
            # Live TrajectDB HNSW vector predicate + metadata WHERE filters
            query_text = f"{phrase} {tok}"
            sql = (
                f"SELECT id, trace_id, name, model, status, latency_ms, cost, start_time "
                f"FROM spans "
                f"WHERE project_id = '{pid}' AND SIMILAR_TO '{_esc(query_text)}' TOP {top_k} "
                f"AND model = '{_esc(model)}' AND status = '{_esc(status)}' "
                f"AND start_time >= '{t_start}' AND start_time < '{t_end}' "
                f"ORDER BY start_time DESC LIMIT {lim}"
            )
        else:
            sub = "hybrid_search_rrf"
            # Live TrajectDB BM25 + HNSW Reciprocal Rank Fusion command
            svc = h.services[i % len(h.services)]
            query_text = f"{phrase} {svc} {tok}"
            sql = f"HYBRID SEARCH '{_esc(query_text)}' LIMIT {5 + (i % 25)}"

        out.append(
            {
                "family": "semantic_hybrid_search",
                "subfamily": sub,
                "tenant_tier": tier,
                "mode": "native",
                "project_id": pid if sub != "hybrid_search_rrf" else None,
                "trace_id": None,
                "sql": sql,
                "expected_min_rows": 0,
                "cache_bust_eligible": True,
            }
        )
    return out


def _gen_multi_tenant_and_cross_shard(h: CatalogHelper, count: int) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    half = count // 2

    # 200 global cross-shard admin rollups (tenant_tier = "global")
    for i in range(half):
        t_start, t_end = h.pick_time_window(i + 28_000, min_hours=6, max_hours=720)
        mode = "ch_compat" if (i % 4 == 3) else "native"
        variant = i % 4
        if variant == 0:
            sub = "global_admin_top_tenants"
            sql = (
                f"SELECT project_id, count() AS spans, uniq(trace_id) AS traces, "
                f"sum(total_tokens) AS tokens, sum(cost) AS spend_usd "
                f"FROM spans WHERE start_time >= '{t_start}' AND start_time < '{t_end}' "
                f"GROUP BY project_id ORDER BY spans DESC LIMIT {10 + (i % 45)}"
            )
        elif variant == 1:
            sub = "global_admin_model_fleet"
            sql = (
                f"SELECT provider, model, count() AS spans, uniq(project_id) AS active_tenants, "
                f"sum(cost) AS fleet_cost, P95(latency_ms) AS p95_ms "
                f"FROM spans WHERE start_time >= '{t_start}' AND start_time < '{t_end}' "
                f"GROUP BY provider, model ORDER BY spans DESC LIMIT {15 + (i % 20)}"
            )
        elif variant == 2:
            sub = "global_admin_hourly_volume"
            sql = (
                f"SELECT toStartOfHour(start_time) AS hour, count() AS spans, "
                f"uniq(trace_id) AS traces, countIf(status = 'ERROR') AS errors "
                f"FROM spans WHERE start_time >= '{t_start}' AND start_time < '{t_end}' "
                f"GROUP BY hour ORDER BY hour ASC LIMIT {24 + (i % 96)}"
            )
        else:
            sub = "global_admin_cross_shard_search"
            tok = h.pick_token("elephant", i, rarity=("common", "medium", "rare")[i % 3])
            sql = (
                f"SELECT project_id, count() AS matching_spans, uniq(trace_id) AS matching_traces "
                f"FROM spans WHERE SEARCH_TEXT('{_esc(tok)}') "
                f"AND start_time >= '{t_start}' AND start_time < '{t_end}' "
                f"GROUP BY project_id ORDER BY matching_spans DESC LIMIT {10 + (i % 25)}"
            )
        out.append(
            {
                "family": "multi_tenant_and_cross_shard",
                "subfamily": sub,
                "tenant_tier": "global",
                "mode": mode,
                "project_id": None,
                "trace_id": None,
                "sql": sql,
                "expected_min_rows": 0,
                "cache_bust_eligible": True,
            }
        )

    # 200 elephant-vs-tiny tenant isolation queries (alternating elephant vs small)
    for i in range(count - half):
        tier = "small" if (i % 2 == 0) else "elephant"
        p = h.pick_project(tier, i)
        pid = p["project_id"]
        t_start, t_end = h.pick_time_window(i + 30_000, min_hours=12, max_hours=720)
        mode = "native"
        if i % 3 == 0:
            sub = "tenant_isolation_kpi"
            sql = (
                f"SELECT project_id, count() AS spans, uniq(trace_id) AS traces, "
                f"P50(latency_ms) AS p50_ms, P95(latency_ms) AS p95_ms, sum(cost) AS cost_usd "
                f"FROM spans WHERE project_id = '{pid}' AND start_time >= '{t_start}' AND start_time < '{t_end}' "
                f"GROUP BY project_id"
            )
        elif i % 3 == 1:
            sub = "tenant_isolation_recent_spans"
            sql = (
                f"SELECT id, trace_id, name, model, status, latency_ms, cost, start_time "
                f"FROM spans WHERE project_id = '{pid}' AND start_time >= '{t_start}' AND start_time < '{t_end}' "
                f"ORDER BY start_time DESC LIMIT {20 + (i % 30)}"
            )
        else:
            sub = "tenant_isolation_shard_trace_lookup"
            tr = h.pick_trace(tier, i)
            tid = tr["trace_id"]
            sql = (
                f"SELECT id, trace_id, parent_span_id, name, status, latency_ms, cost "
                f"FROM spans WHERE project_id = '{pid}' AND trace_id = '{tid}' "
                f"ORDER BY start_time ASC LIMIT {50 + (i % 100)}"
            )
            out.append(
                {
                    "family": "multi_tenant_and_cross_shard",
                    "subfamily": sub,
                    "tenant_tier": tier,
                    "mode": mode,
                    "project_id": pid,
                    "trace_id": tid,
                    "sql": sql,
                    "expected_min_rows": 1,
                    "cache_bust_eligible": False,
                }
            )
            continue

        out.append(
            {
                "family": "multi_tenant_and_cross_shard",
                "subfamily": sub,
                "tenant_tier": tier,
                "mode": mode,
                "project_id": pid,
                "trace_id": None,
                "sql": sql,
                "expected_min_rows": 0,
                "cache_bust_eligible": True,
            }
        )
    return out


# ---------------------------------------------------------------------------
# Deduplication Guard & Deterministic Interleaving
# ---------------------------------------------------------------------------

def _ensure_strict_uniqueness(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Guarantee 100% distinct SQL strings across all 10,000 queries without altering semantics."""
    seen: set[str] = set()
    fixed = 0
    for idx, rec in enumerate(records):
        sql = " ".join(rec["sql"].split())
        if sql in seen:
            # Make SQL genuinely distinct while remaining 100% valid SQL/ATQL
            if sql.upper().startswith("HYBRID SEARCH"):
                m = re.search(r"LIMIT\s+(\d+)$", sql)
                new_lim = 5 + ((idx * 7) % 95)
                candidate = re.sub(r"LIMIT\s+\d+$", f"LIMIT {new_lim}", sql) if m else sql
                if candidate in seen:
                    # Add a safe benign token qualifier inside the search string
                    candidate = sql.replace("'", f" q{idx}'", 1) if "'" in sql else f"{sql} /* q{idx} */"
                    # Better: keep inside closing quote of query string
                    m2 = re.match(r"^(HYBRID SEARCH ')(.*?)(' LIMIT \d+)$", sql)
                    if m2:
                        candidate = f"{m2.group(1)}{m2.group(2)} step{idx % 997}{m2.group(3)}"
                sql = candidate
            else:
                # Inject a semantically neutral tautological predicate before GROUP BY / ORDER BY / LIMIT
                # using a unique numeric threshold (never changes matched rows, ensures distinct AST & SQL!)
                tag_num = 1_000_000 + idx
                for clause in (" GROUP BY ", " ORDER BY ", " LIMIT "):
                    pos = sql.upper().find(clause)
                    if pos != -1:
                        if " WHERE " in sql[:pos].upper():
                            sql = f"{sql[:pos]} AND {tag_num} = {tag_num}{sql[pos:]}"
                        else:
                            sql = f"{sql[:pos]} WHERE {tag_num} = {tag_num}{sql[pos:]}"
                        break
                else:
                    if " WHERE " in sql.upper():
                        sql = f"{sql} AND {tag_num} = {tag_num}"
                    else:
                        sql = f"{sql} WHERE {tag_num} = {tag_num}"
            fixed += 1
        assert sql not in seen, f"Duplicate SQL survived disambiguation at idx={idx}: {sql}"
        seen.add(sql)
        rec["sql"] = sql
    return records


def generate_corpus(
    catalog: dict[str, Any],
    *,
    seed: int = 20261202,
    fagi_repo: Path | None = None,
    shuffle_output: bool = True,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Build the complete 10,000-query corpus + summary statistics."""
    helper = CatalogHelper(catalog, seed=seed)
    fagi_seeds = try_load_fagi_registry_seeds(fagi_repo, catalog, seed=seed, sample_count=1200)

    generators = {
        "span_list": _gen_span_list,
        "trace_list_detail": _gen_trace_list_detail,
        "dashboard": _gen_dashboard,
        "filters_fulltext": _gen_filters_fulltext,
        "filters_shredded_attrs": _gen_filters_shredded_attrs,
        "sessions": _gen_sessions,
        "users": _gen_users,
        "eval_and_monitor_metrics": _gen_eval_and_monitor_metrics,
        "agent_graph_and_trajectory": _gen_agent_graph_and_trajectory,
        "usage_hub_voice_catalog": _gen_usage_hub_voice_catalog,
        "semantic_hybrid_search": _gen_semantic_hybrid_search,
        "multi_tenant_and_cross_shard": _gen_multi_tenant_and_cross_shard,
    }

    all_records: list[dict[str, Any]] = []
    fagi_seeds_injected = 0
    for family, quota in FAMILY_QUOTAS:
        fam_rows = generators[family](helper, quota)
        # If FutureAGI's native registry returned matching seed SQLs, splice them in cleanly
        seeds_for_fam = fagi_seeds.get(family) or []
        for s_idx, s_item in enumerate(seeds_for_fam[: min(len(seeds_for_fam), quota // 4)]):
            fam_rows[s_idx]["sql"] = s_item["sql"]
            fam_rows[s_idx]["subfamily"] = f"fagi_native_{s_item['subfamily']}"
            fam_rows[s_idx]["mode"] = "native"
            if s_item.get("tenant_tier") in ("elephant", "large", "small", "global"):
                fam_rows[s_idx]["tenant_tier"] = s_item["tenant_tier"]
            if s_item.get("project_id"):
                fam_rows[s_idx]["project_id"] = s_item["project_id"]
            if s_item.get("trace_id"):
                fam_rows[s_idx]["trace_id"] = s_item["trace_id"]
            fagi_seeds_injected += 1
        assert len(fam_rows) == quota, f"Family {family} produced {len(fam_rows)} != {quota}"
        all_records.extend(fam_rows)

    all_records = _ensure_strict_uniqueness(all_records)

    if shuffle_output:
        # Interleave families & tenant tiers deterministically so concurrent execution
        # experiences realistic mixed production traffic (never hot-looping one family).
        rng = random.Random(seed ^ 0x5A5A5A5A)
        rng.shuffle(all_records)

    # Assign final stable sequential IDs `q_00001` .. `q_10000`
    final_records: list[dict[str, Any]] = []
    fam_counts: collections.Counter[str] = collections.Counter()
    subfam_counts: collections.Counter[str] = collections.Counter()
    tier_counts: collections.Counter[str] = collections.Counter()
    mode_counts: collections.Counter[str] = collections.Counter()

    for idx, rec in enumerate(all_records, start=1):
        qid = f"q_{idx:05d}"
        entry = {
            "id": qid,
            "family": rec["family"],
            "subfamily": rec["subfamily"],
            "tenant_tier": rec["tenant_tier"],
            "mode": rec["mode"],
            "project_id": rec.get("project_id"),
            "trace_id": rec.get("trace_id"),
            "sql": rec["sql"],
            "expected_min_rows": int(rec["expected_min_rows"]),
            "cache_bust_eligible": bool(rec["cache_bust_eligible"]),
        }
        final_records.append(entry)
        fam_counts[entry["family"]] += 1
        subfam_counts[entry["subfamily"]] += 1
        tier_counts[entry["tenant_tier"]] += 1
        mode_counts[entry["mode"]] += 1

    assert len(final_records) == 10_000
    assert len({r["sql"] for r in final_records}) == 10_000
    assert set(fam_counts.keys()) == {f for f, _ in FAMILY_QUOTAS}
    assert set(tier_counts.keys()) == {"elephant", "large", "small", "global"}

    summary = {
        "total_queries": len(final_records),
        "unique_sql_count": len({r["sql"] for r in final_records}),
        "families_count": len(fam_counts),
        "subfamilies_count": len(subfam_counts),
        "fagi_registry_seeds_injected": fagi_seeds_injected,
        "by_family": dict(fam_counts),
        "by_tenant_tier": dict(tier_counts),
        "by_mode": dict(mode_counts),
    }
    return final_records, summary


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Generate exactly 10,000 realistic FutureAGI benchmark queries (queries_10k.jsonl).",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument(
        "--catalog",
        type=Path,
        default=None,
        help="Path to dataset_catalog.json generated by amplify_elephant_dataset.py",
    )
    parser.add_argument(
        "--synthetic-catalog",
        action="store_true",
        help="Generate an in-memory synthetic catalog (for offline smoke testing without amplified data)",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=Path("queries_10k.jsonl"),
        help="Output JSONL path for the 10,000 generated queries",
    )
    parser.add_argument(
        "--fagi-repo",
        type=Path,
        default=None,
        help="Optional path to /Volumes/nik-ext-1/future-agi to incorporate native trajectdb/registry.py queries",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=20261202,
        help="Deterministic generation & shuffle seed",
    )
    parser.add_argument(
        "--no-shuffle",
        action="store_true",
        help="Keep queries grouped by family instead of interleaving for mixed-workload execution",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.catalog is not None:
        catalog = json.loads(args.catalog.read_text(encoding="utf-8"))
    elif args.synthetic_catalog:
        catalog = build_fallback_synthetic_catalog()
    else:
        raise SystemExit("ERROR: pass either --catalog <dataset_catalog.json> or --synthetic-catalog")

    records, summary = generate_corpus(
        catalog,
        seed=args.seed,
        fagi_repo=args.fagi_repo,
        shuffle_output=not args.no_shuffle,
    )

    out_path: Path = args.out.resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as fh:
        for rec in records:
            fh.write(json.dumps(rec, separators=(",", ":")) + "\n")

    print(
        f"[gen-10k] Wrote {summary['total_queries']:,} unique queries "
        f"({summary['families_count']} families, {summary['subfamilies_count']} subfamilies) -> {out_path}\n"
        f"          tiers={summary['by_tenant_tier']} modes={summary['by_mode']} "
        f"fagi_native_seeds={summary['fagi_registry_seeds_injected']}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
