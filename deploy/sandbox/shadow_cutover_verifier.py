#!/usr/bin/env python3
"""
TrajectDB Production Shadow / Canary Cutover Verifier (v1.7.0).

Zero external pip dependencies for HTTP mode (pure Python 3 standard library).

Concurrently dual-runs any JSONL/SQL workload (or the built-in 12-query
production AI telemetry + custom-table parity suite) against:
  - Primary Baseline: ClickHouse HTTP (:8123), a second TrajectDB endpoint,
    or a DuckDB endpoint (`duckdb://...` / HTTP)
  - Candidate TrajectDB: HTTP (:4318) via `/api/v1/query` or ClickHouse HTTP
    `/?default_format=JSONCompact`

Produces a machine-readable JSON + Markdown Cutover Go/No-Go Scorecard with:
  - Exact normalized row-set SHA-256 hash parity (100.0% required for GO)
    with configurable float tolerance (default 1e-5) and order-insensitive
    multiset comparison for unordered queries
  - Side-by-side P50 / P95 / P99 latency & speedup ratios
  - Error-rate delta (0.00% required for GO)
  - Live storage footprint telemetry & projected monthly Cloud TCO savings
  - Built-in `--self-test --trajectdb-bin ./target/release/trajectdb` mode
    that launches two isolated ephemeral TrajectDB nodes, ingests realistic
    multi-tenant AI telemetry + custom-table data, runs all 12 parity queries
    across ClickHouse HTTP JSONCompact vs TrajectDB native JSON, verifies
    12/12 PASS + GO, and exits 0.

Examples:
  # Self-test using a local TrajectDB binary (zero external services needed)
  python3 deploy/sandbox/shadow_cutover_verifier.py \\
    --self-test --trajectdb-bin ./target/release/trajectdb

  # Shadow cutover verification: ClickHouse (:8123) vs TrajectDB (:4318)
  python3 deploy/sandbox/shadow_cutover_verifier.py \\
    --baseline-url http://clickhouse.internal:8123 \\
    --baseline-protocol clickhouse-http \\
    --candidate-url http://trajectdb.internal:4318 \\
    --candidate-protocol trajectdb-json \\
    --iterations 5 \\
    --json-out /tmp/cutover_scorecard.json \\
    --md-out /tmp/cutover_scorecard.md
"""

from __future__ import annotations

import argparse
import atexit
import base64
import concurrent.futures
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple
import urllib.error
import urllib.parse
import urllib.request


DEFAULT_FLOAT_TOL = 1e-5
DEFAULT_HTTP_TIMEOUT_SECS = 30.0


# ── Data Models ────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class QuerySpec:
    query_id: str
    name: str
    category: str
    sql: str
    ordered: bool = True


@dataclass
class QueryExecResult:
    ok: bool
    latency_ms: float
    columns: List[str] = field(default_factory=list)
    rows: List[List[Any]] = field(default_factory=list)
    row_count: int = 0
    error: Optional[str] = None
    http_status: Optional[int] = None


@dataclass
class ParityCheck:
    passed: bool
    match_mode: str
    baseline_hash: str
    candidate_hash: str
    baseline_rows: int
    candidate_rows: int
    diff_summary: Optional[str] = None


@dataclass
class QueryScorecard:
    query_id: str
    name: str
    category: str
    ordered: bool
    iterations: int
    parity_passed: bool
    match_mode: str
    baseline_hash: str
    candidate_hash: str
    baseline_rows: int
    candidate_rows: int
    baseline_p50_ms: float
    baseline_p95_ms: float
    baseline_p99_ms: float
    candidate_p50_ms: float
    candidate_p95_ms: float
    candidate_p99_ms: float
    speedup_p50: float
    speedup_p95: float
    speedup_p99: float
    baseline_errors: int
    candidate_errors: int
    diff_summary: Optional[str] = None
    baseline_last_error: Optional[str] = None
    candidate_last_error: Optional[str] = None


@dataclass
class StorageAndTcoSummary:
    baseline_measured_bytes: Optional[int]
    candidate_measured_bytes: Optional[int]
    candidate_total_spans: Optional[int]
    candidate_columnar_segments: Optional[int]
    measured_compression_ratio: Optional[float]
    daily_raw_gb: float
    retention_days: int
    total_raw_tb: float
    baseline_compression_ratio: float
    candidate_compression_ratio: float
    baseline_stored_tb: float
    candidate_stored_tb: float
    baseline_monthly_storage_usd: float
    candidate_monthly_storage_usd: float
    baseline_monthly_compute_usd: float
    candidate_monthly_compute_usd: float
    baseline_monthly_total_usd: float
    candidate_monthly_total_usd: float
    monthly_savings_usd: float
    annual_savings_usd: float
    tco_reduction_pct: float


# ── Built-In 12-Query Production AI Telemetry + Custom-Table Parity Suite ─────


BUILTIN_CUTOVER_SUITE: List[QuerySpec] = [
    QuerySpec(
        query_id="Q01",
        name="Global Telemetry KPIs",
        category="telemetry-agg",
        sql=(
            "SELECT "
            "COUNT(*) AS span_count, "
            "COUNT(DISTINCT trace_id) AS trace_count, "
            "SUM(input_tokens) AS total_input_tokens, "
            "SUM(output_tokens) AS total_output_tokens, "
            "SUM(cost_usd) AS total_cost_usd, "
            "AVG(duration_ms) AS avg_duration_ms "
            "FROM spans"
        ),
        ordered=True,
    ),
    QuerySpec(
        query_id="Q02",
        name="Per-Model Cost & Latency Rollup",
        category="telemetry-groupby",
        sql=(
            "SELECT "
            "model, "
            "COUNT(*) AS span_count, "
            "SUM(input_tokens) AS in_toks, "
            "SUM(output_tokens) AS out_toks, "
            "SUM(cost_usd) AS total_cost, "
            "AVG(duration_ms) AS avg_latency_ms "
            "FROM spans "
            "GROUP BY model "
            "ORDER BY total_cost DESC, model ASC"
        ),
        ordered=True,
    ),
    QuerySpec(
        query_id="Q03",
        name="Multi-Tenant Project & Environment Rollup",
        category="multi-tenant",
        sql=(
            "SELECT "
            "project_id, "
            "environment, "
            "COUNT(*) AS spans_total, "
            "SUM(CASE WHEN status = 'ERROR' THEN 1 ELSE 0 END) AS error_spans, "
            "SUM(total_tokens) AS tokens_total, "
            "SUM(cost_usd) AS spend_usd "
            "FROM spans "
            "GROUP BY project_id, environment "
            "ORDER BY project_id ASC, environment ASC"
        ),
        ordered=True,
    ),
    QuerySpec(
        query_id="Q04",
        name="Agent Error Breakdown by Model",
        category="error-triage",
        sql=(
            "SELECT "
            "agent_name, "
            "model, "
            "COUNT(*) AS error_count, "
            "AVG(duration_ms) AS avg_error_ms "
            "FROM spans "
            "WHERE status = 'ERROR' "
            "GROUP BY agent_name, model "
            "ORDER BY error_count DESC, agent_name ASC, model ASC"
        ),
        ordered=True,
    ),
    QuerySpec(
        query_id="Q05",
        name="Tool Call Execution Latency Profile",
        category="tool-telemetry",
        sql=(
            "SELECT "
            "tool_name, "
            "COUNT(*) AS calls, "
            "MIN(duration_ms) AS min_ms, "
            "AVG(duration_ms) AS avg_ms, "
            "MAX(duration_ms) AS max_ms "
            "FROM spans "
            "WHERE kind = 'TOOL' "
            "GROUP BY tool_name "
            "ORDER BY avg_ms DESC, tool_name ASC"
        ),
        ordered=True,
    ),
    QuerySpec(
        query_id="Q06",
        name="Top-10 Highest-Cost Traces",
        category="cost-attribution",
        sql=(
            "SELECT "
            "trace_id, "
            "project_id, "
            "agent_name, "
            "COUNT(*) AS span_count, "
            "SUM(total_tokens) AS trace_tokens, "
            "SUM(cost_usd) AS trace_cost "
            "FROM spans "
            "GROUP BY trace_id, project_id, agent_name "
            "ORDER BY trace_cost DESC, trace_id ASC "
            "LIMIT 10"
        ),
        ordered=True,
    ),
    QuerySpec(
        query_id="Q07",
        name="LLM Streaming TTFT SLO Breakdown",
        category="latency-slo",
        sql=(
            "SELECT "
            "provider, "
            "model, "
            "COUNT(*) AS llm_calls, "
            "AVG(ttft_ms) AS avg_ttft_ms, "
            "MAX(ttft_ms) AS max_ttft_ms, "
            "AVG(duration_ms) AS avg_duration_ms "
            "FROM spans "
            "WHERE kind = 'LLM' AND ttft_ms > 0 "
            "GROUP BY provider, model "
            "ORDER BY provider ASC, model ASC"
        ),
        ordered=True,
    ),
    QuerySpec(
        query_id="Q08",
        name="Multi-Turn Session Depth Funnel (HAVING)",
        category="session-analytics",
        sql=(
            "SELECT "
            "session_id, "
            "user_id, "
            "COUNT(*) AS turns, "
            "SUM(total_tokens) AS session_tokens, "
            "SUM(cost_usd) AS session_cost "
            "FROM spans "
            "GROUP BY session_id, user_id "
            "HAVING COUNT(*) >= 4 "
            "ORDER BY session_tokens DESC, session_id ASC "
            "LIMIT 15"
        ),
        ordered=True,
    ),
    QuerySpec(
        query_id="Q09",
        name="Unordered Active Production Users (Set Hash)",
        category="unordered-parity",
        sql=(
            "SELECT DISTINCT user_id, project_id "
            "FROM spans "
            "WHERE environment = 'prod'"
        ),
        ordered=False,
    ),
    QuerySpec(
        query_id="Q10",
        name="Custom Table Eval Suite Pass Summary",
        category="custom-table-agg",
        sql=(
            "SELECT "
            "suite_name, "
            "model, "
            "COUNT(*) AS run_count, "
            "SUM(passed) AS passed_runs, "
            "AVG(score) AS avg_score, "
            "MIN(score) AS min_score, "
            "MAX(score) AS max_score "
            "FROM eval_runs "
            "GROUP BY suite_name, model "
            "ORDER BY suite_name ASC, model ASC"
        ),
        ordered=True,
    ),
    QuerySpec(
        query_id="Q11",
        name="Custom Table Cross-Join Eval & Tenant Budgets",
        category="custom-table-join",
        sql=(
            "SELECT "
            "b.project_id AS project_id, "
            "b.tier AS tier, "
            "b.monthly_budget_usd AS monthly_budget_usd, "
            "COUNT(*) AS eval_count, "
            "AVG(e.score) AS mean_eval_score, "
            "SUM(e.eval_cost_usd) AS eval_spend_usd "
            "FROM eval_runs e "
            "JOIN tenant_budgets b ON e.project_id = b.project_id "
            "GROUP BY b.project_id, b.tier, b.monthly_budget_usd "
            "ORDER BY b.project_id ASC"
        ),
        ordered=True,
    ),
    QuerySpec(
        query_id="Q12",
        name="Custom Table High-Score Filtered Top-K",
        category="custom-table-filter",
        sql=(
            "SELECT "
            "run_id, "
            "project_id, "
            "suite_name, "
            "model, "
            "score, "
            "latency_ms "
            "FROM eval_runs "
            "WHERE passed = 1 AND score >= 0.85 "
            "ORDER BY score DESC, run_id ASC "
            "LIMIT 20"
        ),
        ordered=True,
    ),
]


# ── Utility Helpers ────────────────────────────────────────────────────────────


def percentile(values: Sequence[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return float(ordered[0])
    rank = (pct / 100.0) * (len(ordered) - 1)
    lo = int(math.floor(rank))
    hi = int(math.ceil(rank))
    if lo == hi:
        return float(ordered[lo])
    frac = rank - lo
    return float(ordered[lo] * (1.0 - frac) + ordered[hi] * frac)


def safe_speedup(baseline_ms: float, candidate_ms: float) -> float:
    if candidate_ms <= 0.0:
        return 1.0 if baseline_ms <= 0.0 else 999.0
    return baseline_ms / candidate_ms


def parse_header_args(raw_headers: Optional[Sequence[str]]) -> Dict[str, str]:
    headers: Dict[str, str] = {}
    if not raw_headers:
        return headers
    for entry in raw_headers:
        if ":" not in entry:
            raise ValueError(f"Invalid header format (expected 'Key: Value'): {entry!r}")
        k, v = entry.split(":", 1)
        headers[k.strip()] = v.strip()
    return headers


def has_top_level_order_by(sql: str) -> bool:
    # Strip single/double quoted strings and inspect outer depth only.
    cleaned = re.sub(r"'([^']|'')*'", "''", sql)
    cleaned = re.sub(r'"([^"]|"")*"', '""', cleaned)
    depth = 0
    outer_tokens: List[str] = []
    for ch in cleaned:
        if ch == "(":
            depth += 1
            outer_tokens.append(" ")
        elif ch == ")":
            depth = max(0, depth - 1)
            outer_tokens.append(" ")
        elif depth == 0:
            outer_tokens.append(ch)
    outer_sql = "".join(outer_tokens)
    return bool(re.search(r"\bORDER\s+BY\b", outer_sql, flags=re.IGNORECASE))


def load_workload_file(path: Path) -> List[QuerySpec]:
    text = path.read_text(encoding="utf-8")
    suffix = path.suffix.lower()
    specs: List[QuerySpec] = []

    if suffix in (".jsonl", ".ndjson"):
        idx = 0
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or stripped.startswith("//"):
                continue
            idx += 1
            if stripped.startswith("{"):
                obj = json.loads(stripped)
                sql = str(obj.get("sql") or obj.get("query") or "").strip().rstrip(";")
                if not sql:
                    continue
                qid = str(obj.get("id") or obj.get("query_id") or f"W{idx:02d}")
                name = str(obj.get("name") or qid)
                category = str(obj.get("category") or "custom-workload")
                ordered = (
                    bool(obj["ordered"])
                    if "ordered" in obj
                    else has_top_level_order_by(sql)
                )
                specs.append(
                    QuerySpec(
                        query_id=qid,
                        name=name,
                        category=category,
                        sql=sql,
                        ordered=ordered,
                    )
                )
            else:
                sql = stripped.rstrip(";")
                specs.append(
                    QuerySpec(
                        query_id=f"W{idx:02d}",
                        name=f"Workload Query {idx}",
                        category="custom-workload",
                        sql=sql,
                        ordered=has_top_level_order_by(sql),
                    )
                )
    else:
        # Parse semicolon-delimited .sql file with optional `-- name:` / `-- ordered:` headers
        chunks = text.split(";")
        idx = 0
        for raw_chunk in chunks:
            name_override: Optional[str] = None
            category_override = "custom-sql"
            ordered_override: Optional[bool] = None
            sql_lines: List[str] = []
            for ln in raw_chunk.splitlines():
                s = ln.strip()
                if s.startswith("--"):
                    meta = s[2:].strip()
                    low = meta.lower()
                    if low.startswith("name:"):
                        name_override = meta[5:].strip()
                    elif low.startswith("category:"):
                        category_override = meta[9:].strip()
                    elif low.startswith("ordered:"):
                        ordered_override = meta[8:].strip().lower() in ("1", "true", "yes")
                    continue
                if s:
                    sql_lines.append(ln)
            sql = "\n".join(sql_lines).strip()
            if not sql:
                continue
            idx += 1
            ordered = (
                ordered_override
                if ordered_override is not None
                else has_top_level_order_by(sql)
            )
            specs.append(
                QuerySpec(
                    query_id=f"S{idx:02d}",
                    name=name_override or f"SQL Query {idx}",
                    category=category_override,
                    sql=sql,
                    ordered=ordered,
                )
            )

    if not specs:
        raise ValueError(f"No executable queries found in workload file: {path}")
    return specs


# ── HTTP / Engine Query Clients (Zero External Dependencies) ──────────────────


class QueryClient:
    def execute(self, sql: str) -> QueryExecResult:
        raise NotImplementedError

    def probe_storage_bytes(self) -> Tuple[Optional[int], Optional[int], Optional[int]]:
        """Return (disk_bytes, total_spans, columnar_segments) when available."""
        return (None, None, None)


def _http_request(
    url: str,
    method: str = "GET",
    body: Optional[bytes] = None,
    headers: Optional[Dict[str, str]] = None,
    timeout: float = DEFAULT_HTTP_TIMEOUT_SECS,
) -> Tuple[int, bytes]:
    req = urllib.request.Request(url=url, data=body, method=method)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return int(resp.status), resp.read()
    except urllib.error.HTTPError as exc:
        err_body = exc.read() if exc.fp is not None else b""
        return int(exc.code), err_body


class ClickHouseHttpClient(QueryClient):
    """Works against ClickHouse HTTP (:8123) and TrajectDB ClickHouse-HTTP (:4318)."""

    def __init__(
        self,
        base_url: str,
        database: Optional[str] = None,
        user: Optional[str] = None,
        password: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
        timeout: float = DEFAULT_HTTP_TIMEOUT_SECS,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.database = database
        self.timeout = timeout
        self.headers: Dict[str, str] = {
            "Content-Type": "text/plain; charset=utf-8",
            "Accept": "application/json",
        }
        if user:
            self.headers["X-ClickHouse-User"] = user
            if password is not None:
                self.headers["X-ClickHouse-Key"] = password
                token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
                self.headers["Authorization"] = f"Basic {token}"
        if extra_headers:
            self.headers.update(extra_headers)

    def _endpoint_url(self, extra_params: Optional[Dict[str, str]] = None) -> str:
        params: Dict[str, str] = {"default_format": "JSONCompact"}
        if self.database:
            params["database"] = self.database
        if extra_params:
            params.update(extra_params)
        return f"{self.base_url}/?{urllib.parse.urlencode(params)}"

    def execute(self, sql: str) -> QueryExecResult:
        url = self._endpoint_url()
        payload = sql.strip().encode("utf-8")
        t0 = time.perf_counter()
        try:
            status, raw = _http_request(
                url=url,
                method="POST",
                body=payload,
                headers=self.headers,
                timeout=self.timeout,
            )
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            return QueryExecResult(
                ok=False,
                latency_ms=elapsed_ms,
                error=f"HTTP transport error: {exc}",
            )

        if status < 200 or status >= 300:
            snippet = raw.decode("utf-8", errors="replace").strip()[:300]
            return QueryExecResult(
                ok=False,
                latency_ms=elapsed_ms,
                http_status=status,
                error=f"HTTP {status}: {snippet}",
            )

        if not raw.strip():
            return QueryExecResult(
                ok=True,
                latency_ms=elapsed_ms,
                columns=[],
                rows=[],
                row_count=0,
                http_status=status,
            )

        try:
            parsed = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            snippet = raw.decode("utf-8", errors="replace").strip()[:200]
            return QueryExecResult(
                ok=False,
                latency_ms=elapsed_ms,
                http_status=status,
                error=f"Invalid JSONCompact response ({exc}): {snippet}",
            )

        meta = parsed.get("meta") or []
        columns = [str(m.get("name", f"col_{i}")) for i, m in enumerate(meta)]
        data = parsed.get("data") or []
        rows: List[List[Any]] = []
        for row in data:
            if isinstance(row, list):
                rows.append(row)
            elif isinstance(row, dict):
                rows.append([row.get(c) for c in columns])
        return QueryExecResult(
            ok=True,
            latency_ms=elapsed_ms,
            columns=columns,
            rows=rows,
            row_count=len(rows),
            http_status=status,
        )

    def probe_storage_bytes(self) -> Tuple[Optional[int], Optional[int], Optional[int]]:
        # Try TrajectDB /api/v1/stats first if endpoint happens to be TrajectDB
        try:
            status, raw = _http_request(
                url=f"{self.base_url}/api/v1/stats",
                method="GET",
                headers=self.headers,
                timeout=min(self.timeout, 5.0),
            )
            if status == 200:
                stats = json.loads(raw.decode("utf-8"))
                disk = stats.get("columnar_disk_bytes")
                spans = stats.get("total_spans")
                segs = stats.get("columnar_segments")
                if disk is not None:
                    return (
                        int(disk),
                        int(spans) if spans is not None else None,
                        int(segs) if segs is not None else None,
                    )
        except Exception:
            pass

        # Fallback: ClickHouse system.parts active bytes_on_disk
        try:
            res = self.execute("SELECT sum(bytes_on_disk) AS bytes FROM system.parts WHERE active = 1")
            if res.ok and res.rows and res.rows[0] and res.rows[0][0] is not None:
                return (int(float(res.rows[0][0])), None, None)
        except Exception:
            pass
        return (None, None, None)


class TrajectDbJsonClient(QueryClient):
    """Native TrajectDB JSON SQL client (`POST /api/v1/query`)."""

    def __init__(
        self,
        base_url: str,
        api_key: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
        timeout: float = DEFAULT_HTTP_TIMEOUT_SECS,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.headers: Dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if api_key:
            self.headers["Authorization"] = f"Bearer {api_key}"
            self.headers["X-API-Key"] = api_key
        if extra_headers:
            self.headers.update(extra_headers)

    def execute(self, sql: str) -> QueryExecResult:
        url = f"{self.base_url}/api/v1/query"
        payload = json.dumps({"query": sql.strip()}).encode("utf-8")
        t0 = time.perf_counter()
        try:
            status, raw = _http_request(
                url=url,
                method="POST",
                body=payload,
                headers=self.headers,
                timeout=self.timeout,
            )
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            return QueryExecResult(
                ok=False,
                latency_ms=elapsed_ms,
                error=f"HTTP transport error: {exc}",
            )

        if status < 200 or status >= 300:
            snippet = raw.decode("utf-8", errors="replace").strip()[:300]
            return QueryExecResult(
                ok=False,
                latency_ms=elapsed_ms,
                http_status=status,
                error=f"HTTP {status}: {snippet}",
            )

        try:
            parsed = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            snippet = raw.decode("utf-8", errors="replace").strip()[:200]
            return QueryExecResult(
                ok=False,
                latency_ms=elapsed_ms,
                http_status=status,
                error=f"Invalid JSON response ({exc}): {snippet}",
            )

        columns = [str(c) for c in (parsed.get("columns") or [])]
        raw_rows = parsed.get("rows") or []
        rows: List[List[Any]] = []
        for item in raw_rows:
            if isinstance(item, dict):
                rows.append([item.get(c) for c in columns])
            elif isinstance(item, list):
                rows.append(item)
        return QueryExecResult(
            ok=True,
            latency_ms=elapsed_ms,
            columns=columns,
            rows=rows,
            row_count=len(rows),
            http_status=status,
        )

    def probe_storage_bytes(self) -> Tuple[Optional[int], Optional[int], Optional[int]]:
        try:
            status, raw = _http_request(
                url=f"{self.base_url}/api/v1/stats",
                method="GET",
                headers=self.headers,
                timeout=min(self.timeout, 5.0),
            )
            if status == 200:
                stats = json.loads(raw.decode("utf-8"))
                disk = stats.get("columnar_disk_bytes")
                spans = stats.get("total_spans")
                segs = stats.get("columnar_segments")
                return (
                    int(disk) if disk is not None else None,
                    int(spans) if spans is not None else None,
                    int(segs) if segs is not None else None,
                )
        except Exception:
            pass
        return (None, None, None)


class DuckDbClient(QueryClient):
    """
    Optional DuckDB baseline client supporting either:
      - Local DuckDB database URI (`duckdb:///path/to/file.duckdb`, requires `duckdb` Python package)
      - DuckDB HTTP query endpoint (`http://...` accepting POST JSON `{"query": sql}` or SQL body)
    """

    def __init__(
        self,
        target: str,
        extra_headers: Optional[Dict[str, str]] = None,
        timeout: float = DEFAULT_HTTP_TIMEOUT_SECS,
    ) -> None:
        self.target = target
        self.timeout = timeout
        self.headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if extra_headers:
            self.headers.update(extra_headers)
        self._local_path: Optional[str] = None
        if target.startswith("duckdb://"):
            self._local_path = target[len("duckdb://") :] or ":memory:"

    def execute(self, sql: str) -> QueryExecResult:
        if self._local_path is not None:
            t0 = time.perf_counter()
            try:
                import duckdb  # type: ignore[import-not-found]
            except ImportError:
                return QueryExecResult(
                    ok=False,
                    latency_ms=(time.perf_counter() - t0) * 1000.0,
                    error="Local duckdb:// URI requires optional 'duckdb' package; HTTP mode needs zero pip deps.",
                )
            try:
                con = duckdb.connect(self._local_path, read_only=(self._local_path != ":memory:"))
                try:
                    cur = con.execute(sql)
                    cols = [d[0] for d in (cur.description or [])]
                    fetched = [list(r) for r in cur.fetchall()]
                finally:
                    con.close()
                return QueryExecResult(
                    ok=True,
                    latency_ms=(time.perf_counter() - t0) * 1000.0,
                    columns=cols,
                    rows=fetched,
                    row_count=len(fetched),
                )
            except Exception as exc:
                return QueryExecResult(
                    ok=False,
                    latency_ms=(time.perf_counter() - t0) * 1000.0,
                    error=f"DuckDB error: {exc}",
                )

        # HTTP endpoint mode (pure stdlib)
        t0 = time.perf_counter()
        try:
            status, raw = _http_request(
                url=self.target,
                method="POST",
                body=json.dumps({"query": sql.strip()}).encode("utf-8"),
                headers=self.headers,
                timeout=self.timeout,
            )
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
        except Exception as exc:
            return QueryExecResult(
                ok=False,
                latency_ms=(time.perf_counter() - t0) * 1000.0,
                error=f"DuckDB HTTP error: {exc}",
            )
        if status < 200 or status >= 300:
            return QueryExecResult(
                ok=False,
                latency_ms=elapsed_ms,
                http_status=status,
                error=f"HTTP {status}: {raw.decode('utf-8', errors='replace')[:250]}",
            )
        parsed = json.loads(raw.decode("utf-8"))
        if isinstance(parsed, dict) and "data" in parsed and "meta" in parsed:
            cols = [str(m.get("name", f"col_{i}")) for i, m in enumerate(parsed["meta"])]
            rows = [list(r) if isinstance(r, list) else [r.get(c) for c in cols] for r in parsed["data"]]
        elif isinstance(parsed, dict) and "rows" in parsed:
            cols = [str(c) for c in (parsed.get("columns") or [])]
            rows = [
                [r.get(c) for c in cols] if isinstance(r, dict) else list(r)
                for r in parsed["rows"]
            ]
        elif isinstance(parsed, list):
            cols = list(parsed[0].keys()) if parsed and isinstance(parsed[0], dict) else []
            rows = [
                [r.get(c) for c in cols] if isinstance(r, dict) else list(r)
                for r in parsed
            ]
        else:
            cols, rows = [], []
        return QueryExecResult(
            ok=True,
            latency_ms=elapsed_ms,
            columns=cols,
            rows=rows,
            row_count=len(rows),
            http_status=status,
        )

    def probe_storage_bytes(self) -> Tuple[Optional[int], Optional[int], Optional[int]]:
        if self._local_path and self._local_path != ":memory:":
            p = Path(self._local_path)
            if p.exists():
                return (p.stat().st_size, None, None)
        return (None, None, None)


# ── Row-Set Normalization & Exact Hash Parity Engine ──────────────────────────


_INT_RE = re.compile(r"^[+-]?\d+$")
_FLOAT_RE = re.compile(r"^[+-]?(?:\d+\.\d*|\.\d+|\d+)(?:[eE][+-]?\d+)?$")


def normalize_cell(value: Any) -> Tuple[str, Any]:
    """
    Canonicalize a single cell into `(kind, canonical_value)`.
    ClickHouse JSONCompact encodes Int64/UInt64 as JSON strings to preserve
    64-bit precision; numeric strings are coerced identically so ClickHouse
    vs TrajectDB comparisons achieve exact parity.
    """
    if value is None:
        return ("null", None)
    if isinstance(value, bool):
        return ("bool", value)
    if isinstance(value, int):
        return ("num", value)
    if isinstance(value, float):
        if math.isnan(value):
            return ("nan", "NaN")
        if math.isinf(value):
            return ("inf", "Inf" if value > 0 else "-Inf")
        if abs(value - round(value)) <= 1e-12 and abs(value) <= (1 << 53):
            return ("num", int(round(value)))
        return ("num", float(value))
    if isinstance(value, str):
        stripped = value.strip()
        if stripped == r"\N":
            return ("null", None)
        # Preserve leading-zero strings like "007" or hex IDs; only coerce clean numbers
        if _INT_RE.match(stripped) and not (
            len(stripped) > 1 and stripped.lstrip("+-").startswith("0")
        ):
            try:
                return ("num", int(stripped))
            except ValueError:
                pass
        elif _FLOAT_RE.match(stripped) and ("." in stripped or "e" in stripped or "E" in stripped):
            try:
                fval = float(stripped)
                if math.isfinite(fval):
                    if abs(fval - round(fval)) <= 1e-12 and abs(fval) <= (1 << 53):
                        return ("num", int(round(fval)))
                    return ("num", fval)
            except ValueError:
                pass
        return ("str", value)
    # Nested JSON array/object -> canonical JSON string
    return ("json", json.dumps(value, sort_keys=True, separators=(",", ":")))


def _quantize_for_hash(kind: str, val: Any, float_tol: float) -> Any:
    if kind == "null":
        return None
    if kind == "num":
        if isinstance(val, int):
            return val
        if isinstance(val, float):
            # Round to 1 order of magnitude finer than float_tol for stable hashing
            decimals = max(0, min(12, int(round(-math.log10(max(float_tol, 1e-12)))) + 1))
            q = round(val, decimals)
            if q == 0.0:
                q = 0.0
            if abs(q - round(q)) <= 1e-12 and abs(q) <= (1 << 53):
                return int(round(q))
            return q
    return f"{kind}:{val}"


def _sort_key_cell(cell: Tuple[str, Any], float_tol: float) -> Tuple[int, Any]:
    kind, val = cell
    if kind == "null":
        return (0, 0)
    if kind == "bool":
        return (1, 1 if val else 0)
    if kind == "num":
        q = _quantize_for_hash(kind, val, float_tol)
        return (2, float(q))
    if kind == "nan":
        return (3, "NaN")
    if kind == "inf":
        return (4, str(val))
    return (5, str(val))


def _sort_key_row(row: List[Tuple[str, Any]], float_tol: float) -> Tuple[Tuple[int, Any], ...]:
    return tuple(_sort_key_cell(c, float_tol) for c in row)


def _cells_equal(
    a: Tuple[str, Any], b: Tuple[str, Any], float_tol: float
) -> Tuple[bool, bool]:
    """Return `(is_equal, used_float_tolerance)`."""
    ka, va = a
    kb, vb = b
    if ka == kb == "null":
        return (True, False)
    if ka == kb == "bool":
        return (va == vb, False)
    if ka == kb == "num":
        if isinstance(va, int) and isinstance(vb, int):
            return (va == vb, False)
        fa, fb = float(va), float(vb)
        if fa == fb:
            return (True, False)
        scale = max(1.0, abs(fa), abs(fb))
        if abs(fa - fb) <= float_tol * scale:
            return (True, True)
        return (False, False)
    if ka == kb:
        return (va == vb, False)
    # Allow bool <-> 0/1 numeric equivalence (ClickHouse UInt8 booleans vs JSON bool)
    if {ka, kb} == {"bool", "num"}:
        bval = va if ka == "bool" else vb
        nval = vb if ka == "bool" else va
        if nval in (0, 1, 0.0, 1.0):
            return (bool(nval) == bval, False)
    return (False, False)


def hash_normalized_rows(
    norm_rows: List[List[Tuple[str, Any]]], float_tol: float
) -> str:
    h = hashlib.sha256()
    for row in norm_rows:
        quantized = [_quantize_for_hash(k, v, float_tol) for (k, v) in row]
        encoded = json.dumps(quantized, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
        h.update(encoded)
        h.update(b"\n")
    return h.hexdigest()


def compare_row_sets(
    baseline: QueryExecResult,
    candidate: QueryExecResult,
    ordered: bool,
    float_tol: float = DEFAULT_FLOAT_TOL,
) -> ParityCheck:
    if not baseline.ok or not candidate.ok:
        return ParityCheck(
            passed=False,
            match_mode="EXECUTION_ERROR",
            baseline_hash="error" if not baseline.ok else "",
            candidate_hash="error" if not candidate.ok else "",
            baseline_rows=baseline.row_count,
            candidate_rows=candidate.row_count,
            diff_summary=(
                f"baseline_err={baseline.error!r} | candidate_err={candidate.error!r}"
            ),
        )

    b_norm = [[normalize_cell(c) for c in row] for row in baseline.rows]
    c_norm = [[normalize_cell(c) for c in row] for row in candidate.rows]

    if not ordered:
        b_norm = sorted(b_norm, key=lambda r: _sort_key_row(r, float_tol))
        c_norm = sorted(c_norm, key=lambda r: _sort_key_row(r, float_tol))

    b_hash = hash_normalized_rows(b_norm, float_tol)
    c_hash = hash_normalized_rows(c_norm, float_tol)

    if len(b_norm) != len(c_norm):
        return ParityCheck(
            passed=False,
            match_mode="ROW_COUNT_MISMATCH",
            baseline_hash=b_hash,
            candidate_hash=c_hash,
            baseline_rows=len(b_norm),
            candidate_rows=len(c_norm),
            diff_summary=f"row count mismatch: baseline={len(b_norm)} vs candidate={len(c_norm)}",
        )

    if b_hash == c_hash:
        return ParityCheck(
            passed=True,
            match_mode="EXACT_HASH" if ordered else "UNORDERED_HASH",
            baseline_hash=b_hash,
            candidate_hash=c_hash,
            baseline_rows=len(b_norm),
            candidate_rows=len(c_norm),
        )

    # Element-by-element float-tolerant verification (handles quantization boundary cases)
    used_tol = False
    for row_idx, (brow, crow) in enumerate(zip(b_norm, c_norm)):
        if len(brow) != len(crow):
            return ParityCheck(
                passed=False,
                match_mode="COLUMN_COUNT_MISMATCH",
                baseline_hash=b_hash,
                candidate_hash=c_hash,
                baseline_rows=len(b_norm),
                candidate_rows=len(c_norm),
                diff_summary=(
                    f"row {row_idx}: column count mismatch baseline={len(brow)} vs candidate={len(crow)}"
                ),
            )
        for col_idx, (bc, cc) in enumerate(zip(brow, crow)):
            eq, tol_hit = _cells_equal(bc, cc, float_tol)
            if not eq:
                return ParityCheck(
                    passed=False,
                    match_mode="VALUE_MISMATCH",
                    baseline_hash=b_hash,
                    candidate_hash=c_hash,
                    baseline_rows=len(b_norm),
                    candidate_rows=len(c_norm),
                    diff_summary=(
                        f"row {row_idx} col {col_idx}: baseline={bc[1]!r} ({bc[0]}) "
                        f"!= candidate={cc[1]!r} ({cc[0]})"
                    ),
                )
            if tol_hit:
                used_tol = True

    # All cells matched within float_tol; align canonical hash for matched row set
    mode = (
        ("FLOAT_TOLERANT" if ordered else "UNORDERED_FLOAT_TOLERANT")
        if used_tol
        else ("EXACT_HASH" if ordered else "UNORDERED_HASH")
    )
    return ParityCheck(
        passed=True,
        match_mode=mode,
        baseline_hash=b_hash,
        candidate_hash=b_hash,
        baseline_rows=len(b_norm),
        candidate_rows=len(c_norm),
    )


# ── Concurrent Dual-Execution Shadow Runner ───────────────────────────────────


def run_shadow_suite(
    baseline_client: QueryClient,
    candidate_client: QueryClient,
    queries: Sequence[QuerySpec],
    iterations: int = 5,
    warmup: int = 1,
    float_tol: float = DEFAULT_FLOAT_TOL,
    concurrency: int = 1,
) -> Tuple[List[QueryScorecard], List[float], List[float], int, int]:
    """
    Execute every query concurrently against Baseline and Candidate across
    `warmup` unmeasured rounds + `iterations` timed rounds.
    """

    def _run_one_query(spec: QuerySpec) -> Tuple[QueryScorecard, List[float], List[float]]:
        b_times: List[float] = []
        c_times: List[float] = []
        b_errors = 0
        c_errors = 0
        b_last_err: Optional[str] = None
        c_last_err: Optional[str] = None
        parity: Optional[ParityCheck] = None

        total_rounds = max(0, warmup) + max(1, iterations)
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pair_pool:
            for r in range(total_rounds):
                fut_b = pair_pool.submit(baseline_client.execute, spec.sql)
                fut_c = pair_pool.submit(candidate_client.execute, spec.sql)
                res_b = fut_b.result()
                res_c = fut_c.result()

                if r < warmup:
                    continue

                if res_b.ok:
                    b_times.append(res_b.latency_ms)
                else:
                    b_errors += 1
                    b_last_err = res_b.error

                if res_c.ok:
                    c_times.append(res_c.latency_ms)
                else:
                    c_errors += 1
                    c_last_err = res_c.error

                round_parity = compare_row_sets(
                    res_b, res_c, ordered=spec.ordered, float_tol=float_tol
                )
                # Keep first failure if any round diverges; otherwise keep latest pass
                if parity is None or (parity.passed and not round_parity.passed):
                    parity = round_parity

        assert parity is not None
        b_p50 = percentile(b_times, 50)
        b_p95 = percentile(b_times, 95)
        b_p99 = percentile(b_times, 99)
        c_p50 = percentile(c_times, 50)
        c_p95 = percentile(c_times, 95)
        c_p99 = percentile(c_times, 99)

        card = QueryScorecard(
            query_id=spec.query_id,
            name=spec.name,
            category=spec.category,
            ordered=spec.ordered,
            iterations=max(1, iterations),
            parity_passed=parity.passed and b_errors == 0 and c_errors == 0,
            match_mode=parity.match_mode,
            baseline_hash=parity.baseline_hash,
            candidate_hash=parity.candidate_hash,
            baseline_rows=parity.baseline_rows,
            candidate_rows=parity.candidate_rows,
            baseline_p50_ms=round(b_p50, 3),
            baseline_p95_ms=round(b_p95, 3),
            baseline_p99_ms=round(b_p99, 3),
            candidate_p50_ms=round(c_p50, 3),
            candidate_p95_ms=round(c_p95, 3),
            candidate_p99_ms=round(c_p99, 3),
            speedup_p50=round(safe_speedup(b_p50, c_p50), 2),
            speedup_p95=round(safe_speedup(b_p95, c_p95), 2),
            speedup_p99=round(safe_speedup(b_p99, c_p99), 2),
            baseline_errors=b_errors,
            candidate_errors=c_errors,
            diff_summary=parity.diff_summary,
            baseline_last_error=b_last_err,
            candidate_last_error=c_last_err,
        )
        return card, b_times, c_times

    cards: List[QueryScorecard] = []
    all_b_times: List[float] = []
    all_c_times: List[float] = []

    if concurrency <= 1:
        for spec in queries:
            card, bt, ct = _run_one_query(spec)
            cards.append(card)
            all_b_times.extend(bt)
            all_c_times.extend(ct)
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as pool:
            results = list(pool.map(_run_one_query, queries))
        for card, bt, ct in results:
            cards.append(card)
            all_b_times.extend(bt)
            all_c_times.extend(ct)

    total_b_err = sum(c.baseline_errors for c in cards)
    total_c_err = sum(c.candidate_errors for c in cards)
    return cards, all_b_times, all_c_times, total_b_err, total_c_err


# ── Storage & Monthly Cloud TCO Savings Calculator ────────────────────────────


def compute_storage_and_tco(
    baseline_measured_bytes: Optional[int],
    candidate_measured_bytes: Optional[int],
    candidate_total_spans: Optional[int],
    candidate_columnar_segments: Optional[int],
    daily_raw_gb: float,
    retention_days: int,
    baseline_compression: float,
    candidate_compression: float,
    baseline_storage_usd_per_gb: float,
    candidate_storage_usd_per_gb: float,
    baseline_vcpus: int,
    candidate_vcpus: int,
    vcpu_usd_per_hour: float,
) -> StorageAndTcoSummary:
    measured_ratio: Optional[float] = None
    if (
        baseline_measured_bytes is not None
        and candidate_measured_bytes is not None
        and candidate_measured_bytes > 0
        and baseline_measured_bytes > 0
    ):
        measured_ratio = round(baseline_measured_bytes / candidate_measured_bytes, 2)

    total_raw_gb = daily_raw_gb * retention_days
    total_raw_tb = total_raw_gb / 1000.0

    b_stored_gb = total_raw_gb / max(baseline_compression, 0.1)
    c_stored_gb = total_raw_gb / max(candidate_compression, 0.1)

    hours_per_month = 730.0
    b_storage_usd = b_stored_gb * baseline_storage_usd_per_gb
    c_storage_usd = c_stored_gb * candidate_storage_usd_per_gb
    b_compute_usd = baseline_vcpus * vcpu_usd_per_hour * hours_per_month
    c_compute_usd = candidate_vcpus * vcpu_usd_per_hour * hours_per_month

    b_total = b_storage_usd + b_compute_usd
    c_total = c_storage_usd + c_compute_usd
    monthly_savings = b_total - c_total
    annual_savings = monthly_savings * 12.0
    tco_reduction_pct = (monthly_savings / b_total * 100.0) if b_total > 0 else 0.0

    return StorageAndTcoSummary(
        baseline_measured_bytes=baseline_measured_bytes,
        candidate_measured_bytes=candidate_measured_bytes,
        candidate_total_spans=candidate_total_spans,
        candidate_columnar_segments=candidate_columnar_segments,
        measured_compression_ratio=measured_ratio,
        daily_raw_gb=round(daily_raw_gb, 2),
        retention_days=retention_days,
        total_raw_tb=round(total_raw_tb, 2),
        baseline_compression_ratio=round(baseline_compression, 2),
        candidate_compression_ratio=round(candidate_compression, 2),
        baseline_stored_tb=round(b_stored_gb / 1000.0, 3),
        candidate_stored_tb=round(c_stored_gb / 1000.0, 3),
        baseline_monthly_storage_usd=round(b_storage_usd, 2),
        candidate_monthly_storage_usd=round(c_storage_usd, 2),
        baseline_monthly_compute_usd=round(b_compute_usd, 2),
        candidate_monthly_compute_usd=round(c_compute_usd, 2),
        baseline_monthly_total_usd=round(b_total, 2),
        candidate_monthly_total_usd=round(c_total, 2),
        monthly_savings_usd=round(monthly_savings, 2),
        annual_savings_usd=round(annual_savings, 2),
        tco_reduction_pct=round(tco_reduction_pct, 2),
    )


# ── Scorecard Builder & Markdown / JSON Renderers ─────────────────────────────


def build_scorecard_payload(
    *,
    mode: str,
    baseline_label: str,
    candidate_label: str,
    queries: List[QueryScorecard],
    all_b_times: List[float],
    all_c_times: List[float],
    total_b_errors: int,
    total_c_errors: int,
    storage_tco: StorageAndTcoSummary,
    float_tol: float,
    min_parity_pct: float,
    max_error_delta_pct: float,
    min_p95_speedup: float,
) -> Dict[str, Any]:
    total_queries = len(queries)
    passed_queries = sum(1 for q in queries if q.parity_passed)
    parity_pct = (passed_queries / total_queries * 100.0) if total_queries else 0.0

    total_execs = sum(q.iterations for q in queries)
    b_err_rate = (total_b_errors / total_execs * 100.0) if total_execs else 0.0
    c_err_rate = (total_c_errors / total_execs * 100.0) if total_execs else 0.0
    err_delta = c_err_rate - b_err_rate

    agg_b_p50 = percentile(all_b_times, 50)
    agg_b_p95 = percentile(all_b_times, 95)
    agg_b_p99 = percentile(all_b_times, 99)
    agg_c_p50 = percentile(all_c_times, 50)
    agg_c_p95 = percentile(all_c_times, 95)
    agg_c_p99 = percentile(all_c_times, 99)
    agg_sp50 = safe_speedup(agg_b_p50, agg_c_p50)
    agg_sp95 = safe_speedup(agg_b_p95, agg_c_p95)
    agg_sp99 = safe_speedup(agg_b_p99, agg_c_p99)

    blocking_reasons: List[str] = []
    if total_queries == 0:
        blocking_reasons.append("No queries executed")
    if parity_pct < min_parity_pct:
        blocking_reasons.append(
            f"Row-set hash parity {parity_pct:.2f}% < required {min_parity_pct:.2f}%"
        )
    if total_c_errors > 0:
        blocking_reasons.append(
            f"Candidate returned {total_c_errors} query error(s) ({c_err_rate:.2f}%)"
        )
    if err_delta > max_error_delta_pct:
        blocking_reasons.append(
            f"Error-rate delta {err_delta:+.2f}% > allowed {max_error_delta_pct:.2f}%"
        )
    if min_p95_speedup > 0.0 and agg_sp95 < min_p95_speedup:
        blocking_reasons.append(
            f"Aggregate P95 speedup {agg_sp95:.2f}x < required {min_p95_speedup:.2f}x"
        )

    verdict = "GO" if not blocking_reasons else "NO-GO"

    return {
        "schema_version": "trajectdb.cutover_scorecard.v1",
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "mode": mode,
        "verdict": verdict,
        "blocking_reasons": blocking_reasons,
        "endpoints": {
            "baseline": baseline_label,
            "candidate": candidate_label,
        },
        "gates": {
            "float_tolerance": float_tol,
            "required_parity_pct": min_parity_pct,
            "max_error_delta_pct": max_error_delta_pct,
            "min_p95_speedup": min_p95_speedup,
        },
        "summary": {
            "total_queries": total_queries,
            "passed_queries": passed_queries,
            "failed_queries": total_queries - passed_queries,
            "parity_pct": round(parity_pct, 2),
            "total_timed_executions_per_side": total_execs,
            "baseline_errors": total_b_errors,
            "candidate_errors": total_c_errors,
            "baseline_error_rate_pct": round(b_err_rate, 4),
            "candidate_error_rate_pct": round(c_err_rate, 4),
            "error_rate_delta_pct": round(err_delta, 4),
            "baseline_p50_ms": round(agg_b_p50, 3),
            "baseline_p95_ms": round(agg_b_p95, 3),
            "baseline_p99_ms": round(agg_b_p99, 3),
            "candidate_p50_ms": round(agg_c_p50, 3),
            "candidate_p95_ms": round(agg_c_p95, 3),
            "candidate_p99_ms": round(agg_c_p99, 3),
            "speedup_p50": round(agg_sp50, 2),
            "speedup_p95": round(agg_sp95, 2),
            "speedup_p99": round(agg_sp99, 2),
        },
        "storage_and_tco": asdict(storage_tco),
        "queries": [asdict(q) for q in queries],
    }


def _fmt_bytes(n: Optional[int]) -> str:
    if n is None:
        return "n/a"
    if n < 1024:
        return f"{n} B"
    if n < 1024 * 1024:
        return f"{n / 1024.0:.1f} KiB"
    if n < 1024 * 1024 * 1024:
        return f"{n / (1024.0 * 1024.0):.2f} MiB"
    return f"{n / (1024.0 * 1024.0 * 1024.0):.2f} GiB"


def render_markdown_scorecard(payload: Dict[str, Any]) -> str:
    s = payload["summary"]
    tco = payload["storage_and_tco"]
    verdict = payload["verdict"]
    lines: List[str] = [
        f"# TrajectDB Production Shadow/Canary Cutover Scorecard — **{verdict}**",
        "",
        f"- **Generated (UTC):** `{payload['generated_at_utc']}`",
        f"- **Mode:** `{payload['mode']}`",
        f"- **Baseline:** `{payload['endpoints']['baseline']}`",
        f"- **Candidate:** `{payload['endpoints']['candidate']}`",
        f"- **Float Tolerance:** `{payload['gates']['float_tolerance']}`",
        "",
        "## Executive Go/No-Go Gate Summary",
        "",
        "| Gate | Measured | Threshold | Status |",
        "| --- | --- | --- | --- |",
        (
            f"| Row-Set Hash Parity | **{s['passed_queries']}/{s['total_queries']} ({s['parity_pct']:.2f}%)** "
            f"| >= {payload['gates']['required_parity_pct']:.2f}% "
            f"| {'PASS' if s['parity_pct'] >= payload['gates']['required_parity_pct'] else 'FAIL'} |"
        ),
        (
            f"| Candidate Error Rate / Delta | **{s['candidate_error_rate_pct']:.2f}% ({s['error_rate_delta_pct']:+.2f}%)** "
            f"| <= {payload['gates']['max_error_delta_pct']:.2f}% "
            f"| {'PASS' if s['candidate_errors'] == 0 and s['error_rate_delta_pct'] <= payload['gates']['max_error_delta_pct'] else 'FAIL'} |"
        ),
        (
            f"| Aggregate Latency (P50 / P95 / P99) | "
            f"Baseline `{s['baseline_p50_ms']:.2f} / {s['baseline_p95_ms']:.2f} / {s['baseline_p99_ms']:.2f} ms` vs "
            f"Candidate `{s['candidate_p50_ms']:.2f} / {s['candidate_p95_ms']:.2f} / {s['candidate_p99_ms']:.2f} ms` "
            f"| Speedup `{s['speedup_p50']:.2f}x / {s['speedup_p95']:.2f}x / {s['speedup_p99']:.2f}x` "
            f"| {'PASS' if payload['gates']['min_p95_speedup'] <= 0 or s['speedup_p95'] >= payload['gates']['min_p95_speedup'] else 'FAIL'} |"
        ),
        "",
    ]

    if payload["blocking_reasons"]:
        lines.append("### Blocking Reasons")
        lines.append("")
        for reason in payload["blocking_reasons"]:
            lines.append(f"- {reason}")
        lines.append("")

    lines.extend(
        [
            "## Per-Query Parity & Latency Breakdown",
            "",
            "| ID | Query | Rows | Mode | Hash (12-char) | Base P50/P95/P99 (ms) | Cand P50/P95/P99 (ms) | P95 Speedup | Result |",
            "| --- | --- | ---: | --- | --- | --- | --- | ---: | --- |",
        ]
    )
    for q in payload["queries"]:
        short_hash = (q["candidate_hash"] or "")[:12]
        status_txt = "PASS" if q["parity_passed"] else "FAIL"
        lines.append(
            f"| {q['query_id']} | {q['name']} | {q['candidate_rows']} | `{q['match_mode']}` | "
            f"`{short_hash}` | "
            f"{q['baseline_p50_ms']:.2f} / {q['baseline_p95_ms']:.2f} / {q['baseline_p99_ms']:.2f} | "
            f"{q['candidate_p50_ms']:.2f} / {q['candidate_p95_ms']:.2f} / {q['candidate_p99_ms']:.2f} | "
            f"{q['speedup_p95']:.2f}x | **{status_txt}** |"
        )
        if not q["parity_passed"] and q.get("diff_summary"):
            lines.append(f"| | Diff: `{q['diff_summary']}` | | | | | | | |")

    lines.extend(
        [
            "",
            "## Storage Footprint & Projected Monthly Cloud TCO Savings",
            "",
            f"- **Measured Baseline Storage:** `{_fmt_bytes(tco['baseline_measured_bytes'])}`",
            f"- **Measured Candidate Storage:** `{_fmt_bytes(tco['candidate_measured_bytes'])}` "
            f"(spans: `{tco['candidate_total_spans']}`, segments: `{tco['candidate_columnar_segments']}`)",
            f"- **Modeled Production Scale:** `{tco['daily_raw_gb']} GB/day` x `{tco['retention_days']}d` = `{tco['total_raw_tb']} TB` raw telemetry",
            "",
            "| Cost Component | Baseline | TrajectDB Candidate | Savings |",
            "| --- | ---: | ---: | ---: |",
            (
                f"| Stored Footprint ({tco['baseline_compression_ratio']}x vs {tco['candidate_compression_ratio']}x) | "
                f"{tco['baseline_stored_tb']:.3f} TB | {tco['candidate_stored_tb']:.3f} TB | "
                f"{tco['baseline_stored_tb'] - tco['candidate_stored_tb']:.3f} TB |"
            ),
            (
                f"| Monthly Storage Cost | ${tco['baseline_monthly_storage_usd']:,.2f} | "
                f"${tco['candidate_monthly_storage_usd']:,.2f} | "
                f"${tco['baseline_monthly_storage_usd'] - tco['candidate_monthly_storage_usd']:,.2f} |"
            ),
            (
                f"| Monthly Compute Cost | ${tco['baseline_monthly_compute_usd']:,.2f} | "
                f"${tco['candidate_monthly_compute_usd']:,.2f} | "
                f"${tco['baseline_monthly_compute_usd'] - tco['candidate_monthly_compute_usd']:,.2f} |"
            ),
            (
                f"| **Total Monthly TCO** | **${tco['baseline_monthly_total_usd']:,.2f}** | "
                f"**${tco['candidate_monthly_total_usd']:,.2f}** | "
                f"**${tco['monthly_savings_usd']:,.2f} ({tco['tco_reduction_pct']:.1f}%)** |"
            ),
            (
                f"| **Projected Annual TCO Savings** | | | **${tco['annual_savings_usd']:,.2f} / yr** |"
            ),
            "",
        ]
    )
    return "\n".join(lines)


# ── Self-Test Mode (2 Ephemeral TrajectDB Instances + Full 12-Query Suite) ────


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _dir_size_bytes(path: Path) -> int:
    total = 0
    for root, _, files in os.walk(path):
        for fname in files:
            fpath = Path(root) / fname
            try:
                total += fpath.stat().st_size
            except OSError:
                pass
    return total


class EphemeralTrajectDbNode:
    def __init__(self, binary: Path, name: str) -> None:
        self.binary = binary
        self.name = name
        self.http_port = _pick_free_port()
        self.health_port = _pick_free_port()
        self.temp_dir = Path(tempfile.mkdtemp(prefix=f"trajectdb_shadow_{name}_"))
        self.proc: Optional[subprocess.Popen[bytes]] = None

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.http_port}"

    def start(self, startup_timeout_secs: float = 20.0) -> None:
        cmd = [
            str(self.binary),
            "serve",
            "--data",
            str(self.temp_dir),
            "--node-id",
            f"shadow-{self.name}",
            "--bind",
            f"127.0.0.1:{self.http_port}",
            "--health-bind",
            f"127.0.0.1:{self.health_port}",
            "--workers",
            "4",
        ]
        self.proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        deadline = time.monotonic() + startup_timeout_secs
        health_url = f"http://127.0.0.1:{self.health_port}/healthz"
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                stderr = self.proc.stderr.read().decode("utf-8", errors="replace") if self.proc.stderr else ""
                raise RuntimeError(
                    f"TrajectDB node '{self.name}' exited prematurely (rc={self.proc.returncode}): {stderr[-600:]}"
                )
            try:
                status, _ = _http_request(health_url, method="GET", timeout=1.0)
                if status == 200:
                    return
            except Exception:
                pass
            time.sleep(0.1)
        raise TimeoutError(
            f"TrajectDB node '{self.name}' did not become healthy at {health_url} within {startup_timeout_secs}s"
        )

    def stop(self) -> None:
        if self.proc is not None:
            if self.proc.poll() is None:
                try:
                    os.killpg(os.getpgid(self.proc.pid), signal.SIGTERM)
                except ProcessLookupError:
                    pass
                try:
                    self.proc.wait(timeout=5.0)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(os.getpgid(self.proc.pid), signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    self.proc.wait(timeout=3.0)
            self.proc = None
        if self.temp_dir.exists():
            shutil.rmtree(self.temp_dir, ignore_errors=True)


def _generate_self_test_dataset() -> Tuple[
    List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]
]:
    """Generate deterministic, realistic multi-tenant AI telemetry + custom-table rows."""
    projects = ["proj-alpha", "proj-beta", "proj-gamma", "proj-delta"]
    envs = ["prod", "staging"]
    models = [
        ("anthropic", "claude-sonnet-4", 0.000003, 0.000015),
        ("openai", "gpt-4.1", 0.000002, 0.000008),
        ("google", "gemini-2.5-pro", 0.00000125, 0.000005),
        ("openai", "gpt-4.1-mini", 0.0000004, 0.0000016),
        ("anthropic", "claude-haiku-3.5", 0.0000008, 0.000004),
    ]
    agents = ["planner-agent", "sql-coder", "rag-researcher", "triage-bot"]
    tools = ["web_search", "sql_exec", "vector_lookup", "code_sandbox", "git_diff"]
    users = [f"usr-{i:02d}" for i in range(1, 13)]

    base_ns = 1_765_000_000_000_000_000  # deterministic timestamp
    spans: List[Dict[str, Any]] = []

    span_seq = 0
    for trace_idx in range(36):
        proj = projects[trace_idx % len(projects)]
        env = envs[0 if (trace_idx % 3) != 2 else 1]
        agent = agents[trace_idx % len(agents)]
        user = users[trace_idx % len(users)]
        session = f"sess-{(trace_idx // 2):03d}"
        trace_id = f"{trace_idx + 1:032x}"
        root_span_id = f"{(trace_idx * 16 + 1):016x}"

        # 6 spans per trace: 1 AGENT root, 3 LLM calls, 2 TOOL calls = 216 spans total
        trace_start_ns = base_ns + trace_idx * 5_000_000_000
        for step in range(6):
            span_seq += 1
            span_id = root_span_id if step == 0 else f"{(trace_idx * 16 + step + 1):016x}"
            parent_id = None if step == 0 else root_span_id
            provider, model, in_rate, out_rate = models[(trace_idx + step) % len(models)]

            if step == 0:
                kind = "AGENT"
                name = f"{agent}.run"
                tool_name = ""
                in_tok = 0
                out_tok = 0
                dur_ms = 1400.0 + (trace_idx % 7) * 185.5
                ttft_ms = 0.0
            elif step in (1, 3, 5):
                kind = "LLM"
                name = f"llm.step_{step}"
                tool_name = ""
                in_tok = 420 + (trace_idx * 37 + step * 110) % 2400
                out_tok = 85 + (trace_idx * 19 + step * 43) % 620
                dur_ms = 240.0 + ((trace_idx * 29 + step * 61) % 900) * 1.25
                ttft_ms = 55.0 + ((trace_idx * 13 + step * 17) % 180) * 1.1
            else:
                kind = "TOOL"
                tool_name = tools[(trace_idx + step) % len(tools)]
                name = f"tool.{tool_name}"
                in_tok = 0
                out_tok = 0
                dur_ms = 45.0 + ((trace_idx * 23 + step * 47) % 420) * 0.85
                ttft_ms = 0.0

            is_err = (trace_idx % 6 == 0 and step == 3) or (trace_idx % 11 == 0 and step == 2)
            status = "ERROR" if is_err else "OK"
            cost_usd = round(in_tok * in_rate + out_tok * out_rate, 6)
            start_ns = trace_start_ns + step * 250_000_000
            end_ns = start_ns + int(dur_ms * 1_000_000)

            row: Dict[str, Any] = {
                "trace_id": trace_id,
                "span_id": span_id,
                "user_id": user,
                "session_id": session,
                "project_id": proj,
                "environment": env,
                "agent_name": agent,
                "name": name,
                "kind": kind,
                "provider": provider,
                "model": model,
                "tool_name": tool_name,
                "status": status,
                "start_ns": start_ns,
                "end_ns": end_ns,
                "duration_ms": round(dur_ms, 3),
                "ttft_ms": round(ttft_ms, 3),
                "input_tokens": in_tok,
                "output_tokens": out_tok,
                "total_tokens": in_tok + out_tok,
                "cost_usd": cost_usd,
            }
            if parent_id is not None:
                row["parent_span_id"] = parent_id
            spans.append(row)

    # Custom table 1: tenant_budgets (4 rows)
    budgets = [
        {"project_id": "proj-alpha", "tier": "enterprise", "monthly_budget_usd": 12000.0},
        {"project_id": "proj-beta", "tier": "growth", "monthly_budget_usd": 4500.0},
        {"project_id": "proj-gamma", "tier": "enterprise", "monthly_budget_usd": 18500.0},
        {"project_id": "proj-delta", "tier": "starter", "monthly_budget_usd": 1500.0},
    ]

    # Custom table 2: eval_runs (60 rows across 3 suites & 5 models)
    suites = ["hallucination_guard", "sql_accuracy", "tool_safety"]
    eval_runs: List[Dict[str, Any]] = []
    for i in range(60):
        proj = projects[i % len(projects)]
        suite = suites[i % len(suites)]
        _, model, _, _ = models[i % len(models)]
        score = round(0.62 + ((i * 17) % 38) * 0.01, 4)
        passed = 1 if score >= 0.78 else 0
        eval_runs.append(
            {
                "run_id": f"eval-{i + 1:04d}",
                "project_id": proj,
                "suite_name": suite,
                "model": model,
                "passed": passed,
                "score": score,
                "latency_ms": round(110.0 + ((i * 31) % 340) * 1.15, 2),
                "eval_cost_usd": round(0.0012 + (i % 9) * 0.00045, 6),
            }
        )

    return spans, budgets, eval_runs


def _seed_trajectdb_node(
    base_url: str,
    spans: List[Dict[str, Any]],
    budgets: List[Dict[str, Any]],
    eval_runs: List[Dict[str, Any]],
    use_ch_insert_for_spans: bool,
) -> None:
    def _post_sql(sql: str) -> None:
        status, body = _http_request(
            url=f"{base_url}/api/v1/query",
            method="POST",
            body=json.dumps({"query": sql}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        if status < 200 or status >= 300:
            raise RuntimeError(
                f"Seed SQL failed (HTTP {status}) on {base_url}: {body.decode('utf-8', errors='replace')}"
            )

    # Create custom relational tables identically on both nodes
    _post_sql(
        "CREATE TABLE IF NOT EXISTS tenant_budgets ("
        "project_id String, tier String, monthly_budget_usd Float64"
        ")"
    )
    _post_sql(
        "CREATE TABLE IF NOT EXISTS eval_runs ("
        "run_id String, project_id String, suite_name String, model String, "
        "passed Int64, score Float64, latency_ms Float64, eval_cost_usd Float64"
        ")"
    )

    # Ingest spans (exercises ClickHouse JSONEachRow on baseline & native /api/v1/spans/batch on candidate)
    if use_ch_insert_for_spans:
        ndjson = "\n".join(json.dumps(s, separators=(",", ":")) for s in spans)
        q = urllib.parse.urlencode({"query": "INSERT INTO spans FORMAT JSONEachRow"})
        status, body = _http_request(
            url=f"{base_url}/?{q}",
            method="POST",
            body=ndjson.encode("utf-8"),
            headers={"Content-Type": "text/plain; charset=utf-8"},
        )
    else:
        status, body = _http_request(
            url=f"{base_url}/api/v1/spans/batch",
            method="POST",
            body=json.dumps({"spans": spans}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
    if status < 200 or status >= 300:
        raise RuntimeError(
            f"Span seed failed (HTTP {status}) on {base_url}: {body.decode('utf-8', errors='replace')}"
        )

    # Ingest custom tables via ClickHouse HTTP JSONEachRow
    for tbl, rows in (("tenant_budgets", budgets), ("eval_runs", eval_runs)):
        ndjson = "\n".join(json.dumps(r, separators=(",", ":")) for r in rows)
        q = urllib.parse.urlencode({"query": f"INSERT INTO {tbl} FORMAT JSONEachRow"})
        status, body = _http_request(
            url=f"{base_url}/?{q}",
            method="POST",
            body=ndjson.encode("utf-8"),
            headers={"Content-Type": "text/plain; charset=utf-8"},
        )
        if status < 200 or status >= 300:
            raise RuntimeError(
                f"Custom table '{tbl}' seed failed (HTTP {status}) on {base_url}: "
                f"{body.decode('utf-8', errors='replace')}"
            )

    # Flush memtable -> real columnar .tseg segments on disk so storage stats are populated
    status, body = _http_request(
        url=f"{base_url}/api/v1/admin/flush",
        method="POST",
        body=b"{}",
        headers={"Content-Type": "application/json"},
    )
    if status < 200 or status >= 300:
        raise RuntimeError(
            f"Flush failed (HTTP {status}) on {base_url}: {body.decode('utf-8', errors='replace')}"
        )


def run_self_test(args: argparse.Namespace) -> int:
    binary = Path(args.trajectdb_bin).expanduser().resolve()
    if not binary.exists():
        print(f"ERROR: --trajectdb-bin not found: {binary}", file=sys.stderr)
        return 2

    nodes: List[EphemeralTrajectDbNode] = []

    def _cleanup_all() -> None:
        for n in nodes:
            n.stop()

    atexit.register(_cleanup_all)

    def _sig_handler(signum: int, _frame: Any) -> None:
        _cleanup_all()
        sys.exit(128 + signum)

    signal.signal(signal.SIGINT, _sig_handler)
    signal.signal(signal.SIGTERM, _sig_handler)

    try:
        baseline_node = EphemeralTrajectDbNode(binary, "baseline")
        candidate_node = EphemeralTrajectDbNode(binary, "candidate")
        nodes.extend([baseline_node, candidate_node])

        print(f"[self-test] Launching 2 isolated TrajectDB nodes using {binary} ...")
        baseline_node.start()
        candidate_node.start()
        print(
            f"[self-test] Baseline (ClickHouse HTTP JSONCompact): {baseline_node.base_url} | "
            f"Candidate (TrajectDB Native JSON): {candidate_node.base_url}"
        )

        spans, budgets, eval_runs = _generate_self_test_dataset()
        _seed_trajectdb_node(
            baseline_node.base_url, spans, budgets, eval_runs, use_ch_insert_for_spans=True
        )
        _seed_trajectdb_node(
            candidate_node.base_url, spans, budgets, eval_runs, use_ch_insert_for_spans=False
        )
        print(
            f"[self-test] Seeded {len(spans)} spans + {len(eval_runs)} eval_runs + "
            f"{len(budgets)} tenant_budgets & flushed columnar segments on both nodes."
        )

        queries = (
            load_workload_file(Path(args.workload_file))
            if args.workload_file
            else list(BUILTIN_CUTOVER_SUITE)
        )

        baseline_client = ClickHouseHttpClient(
            base_url=baseline_node.base_url, timeout=args.timeout_secs
        )
        candidate_client = TrajectDbJsonClient(
            base_url=candidate_node.base_url, timeout=args.timeout_secs
        )

        cards, all_b, all_c, b_err, c_err = run_shadow_suite(
            baseline_client=baseline_client,
            candidate_client=candidate_client,
            queries=queries,
            iterations=args.iterations,
            warmup=args.warmup,
            float_tol=args.float_tol,
            concurrency=args.concurrency,
        )

        b_disk, _, _ = baseline_client.probe_storage_bytes()
        c_disk, c_spans, c_segs = candidate_client.probe_storage_bytes()
        if not b_disk:
            b_disk = _dir_size_bytes(baseline_node.temp_dir)
        if not c_disk:
            c_disk = _dir_size_bytes(candidate_node.temp_dir)

        storage_tco = compute_storage_and_tco(
            baseline_measured_bytes=args.baseline_storage_bytes or b_disk,
            candidate_measured_bytes=args.candidate_storage_bytes or c_disk,
            candidate_total_spans=c_spans,
            candidate_columnar_segments=c_segs,
            daily_raw_gb=args.daily_raw_gb,
            retention_days=args.retention_days,
            baseline_compression=args.baseline_compression,
            candidate_compression=args.candidate_compression,
            baseline_storage_usd_per_gb=args.baseline_storage_usd_per_gb,
            candidate_storage_usd_per_gb=args.candidate_storage_usd_per_gb,
            baseline_vcpus=args.baseline_vcpus,
            candidate_vcpus=args.candidate_vcpus,
            vcpu_usd_per_hour=args.vcpu_usd_per_hour,
        )

        payload = build_scorecard_payload(
            mode="self-test",
            baseline_label=f"trajectdb-clickhouse-http ({baseline_node.base_url})",
            candidate_label=f"trajectdb-native-json ({candidate_node.base_url})",
            queries=cards,
            all_b_times=all_b,
            all_c_times=all_c,
            total_b_errors=b_err,
            total_c_errors=c_err,
            storage_tco=storage_tco,
            float_tol=args.float_tol,
            min_parity_pct=args.min_parity_pct,
            max_error_delta_pct=args.max_error_delta_pct,
            min_p95_speedup=args.min_p95_speedup,
        )
        return _emit_outputs(payload, args)
    finally:
        _cleanup_all()


# ── Live External Shadow Mode & CLI Entrypoint ────────────────────────────────


def _build_client(
    url: str,
    protocol: str,
    *,
    database: Optional[str] = None,
    user: Optional[str] = None,
    password: Optional[str] = None,
    api_key: Optional[str] = None,
    headers: Optional[Dict[str, str]] = None,
    timeout: float = DEFAULT_HTTP_TIMEOUT_SECS,
) -> QueryClient:
    proto = protocol.lower()
    if proto == "auto":
        if url.startswith("duckdb://"):
            proto = "duckdb"
        elif ":8123" in url:
            proto = "clickhouse-http"
        else:
            proto = "trajectdb-json"

    if proto in ("clickhouse-http", "trajectdb-http"):
        return ClickHouseHttpClient(
            base_url=url,
            database=database,
            user=user,
            password=password,
            extra_headers=headers,
            timeout=timeout,
        )
    if proto == "trajectdb-json":
        return TrajectDbJsonClient(
            base_url=url,
            api_key=api_key,
            extra_headers=headers,
            timeout=timeout,
        )
    if proto == "duckdb":
        return DuckDbClient(target=url, extra_headers=headers, timeout=timeout)
    raise ValueError(f"Unsupported protocol: {protocol!r}")


def _emit_outputs(payload: Dict[str, Any], args: argparse.Namespace) -> int:
    md_text = render_markdown_scorecard(payload)

    if args.json_out:
        json_path = Path(args.json_out)
        json_path.parent.mkdir(parents=True, exist_ok=True)
        json_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        print(f"[scorecard] Wrote JSON report -> {json_path}")

    if args.md_out:
        md_path = Path(args.md_out)
        md_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.write_text(md_text + "\n", encoding="utf-8")
        print(f"[scorecard] Wrote Markdown report -> {md_path}")

    if args.print_json:
        print(json.dumps(payload, indent=2))
    else:
        print()
        print(md_text)

    s = payload["summary"]
    verdict = payload["verdict"]
    print(
        f"[verdict] {s['passed_queries']}/{s['total_queries']} PASS "
        f"({s['parity_pct']:.2f}% parity | error delta {s['error_rate_delta_pct']:+.2f}% | "
        f"P50/P95/P99 speedup {s['speedup_p50']:.2f}x/{s['speedup_p95']:.2f}x/{s['speedup_p99']:.2f}x) -> {verdict}"
    )
    return 0 if verdict == "GO" else 1


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="TrajectDB Production Shadow/Canary Cutover Verifier (pure Python 3 stdlib HTTP)."
    )
    p.add_argument(
        "--self-test",
        action="store_true",
        help="Spin up two ephemeral TrajectDB nodes, ingest AI telemetry + custom tables, run all 12 parity queries, verify GO.",
    )
    p.add_argument(
        "--trajectdb-bin",
        default="./target/release/trajectdb",
        help="Path to trajectdb binary used by --self-test (default: ./target/release/trajectdb).",
    )

    p.add_argument(
        "--baseline-url",
        default="http://127.0.0.1:8123",
        help="Baseline endpoint URL (ClickHouse :8123, TrajectDB :4318, or duckdb://path).",
    )
    p.add_argument(
        "--baseline-protocol",
        choices=["auto", "clickhouse-http", "trajectdb-http", "trajectdb-json", "duckdb"],
        default="clickhouse-http",
        help="Wire protocol for baseline endpoint (default: clickhouse-http).",
    )
    p.add_argument("--baseline-database", default=None, help="Optional baseline ClickHouse database.")
    p.add_argument("--baseline-user", default=None, help="Optional baseline ClickHouse username.")
    p.add_argument("--baseline-password", default=None, help="Optional baseline ClickHouse password.")
    p.add_argument(
        "--baseline-header",
        action="append",
        default=[],
        help="Extra HTTP header for baseline ('Key: Value'), repeatable.",
    )

    p.add_argument(
        "--candidate-url",
        default="http://127.0.0.1:4318",
        help="Candidate TrajectDB HTTP endpoint URL (default: http://127.0.0.1:4318).",
    )
    p.add_argument(
        "--candidate-protocol",
        choices=["auto", "trajectdb-json", "clickhouse-http", "trajectdb-http"],
        default="trajectdb-json",
        help="Wire protocol for candidate TrajectDB endpoint (default: trajectdb-json).",
    )
    p.add_argument("--candidate-api-key", default=None, help="Optional TrajectDB API key / Bearer token.")
    p.add_argument(
        "--candidate-header",
        action="append",
        default=[],
        help="Extra HTTP header for candidate ('Key: Value'), repeatable.",
    )

    p.add_argument(
        "--workload-file",
        default=None,
        help="Path to custom .jsonl/.ndjson or .sql query workload (default: built-in 12-query production suite).",
    )
    p.add_argument("--iterations", type=int, default=5, help="Timed iterations per query (default: 5).")
    p.add_argument("--warmup", type=int, default=1, help="Warmup rounds per query (default: 1).")
    p.add_argument("--concurrency", type=int, default=1, help="Parallel query workers (default: 1).")
    p.add_argument(
        "--timeout-secs",
        type=float,
        default=DEFAULT_HTTP_TIMEOUT_SECS,
        help=f"Per-query HTTP timeout in seconds (default: {DEFAULT_HTTP_TIMEOUT_SECS}).",
    )

    # Go/No-Go gate thresholds
    p.add_argument(
        "--float-tol",
        type=float,
        default=DEFAULT_FLOAT_TOL,
        help=f"Relative/absolute floating-point comparison tolerance (default: {DEFAULT_FLOAT_TOL}).",
    )
    p.add_argument(
        "--min-parity-pct",
        type=float,
        default=100.0,
        help="Minimum required normalized row-set hash parity %% for GO (default: 100.0).",
    )
    p.add_argument(
        "--max-error-delta-pct",
        type=float,
        default=0.0,
        help="Maximum allowed candidate-minus-baseline error-rate delta %% for GO (default: 0.0).",
    )
    p.add_argument(
        "--min-p95-speedup",
        type=float,
        default=0.0,
        help="Optional minimum aggregate P95 speedup ratio required for GO (default: 0.0 = informational).",
    )

    # Storage & Cloud TCO modeling inputs
    p.add_argument("--baseline-storage-bytes", type=int, default=None, help="Override measured baseline storage bytes.")
    p.add_argument("--candidate-storage-bytes", type=int, default=None, help="Override measured candidate storage bytes.")
    p.add_argument("--daily-raw-gb", type=float, default=500.0, help="Daily raw telemetry ingest GB for TCO model (default: 500).")
    p.add_argument("--retention-days", type=int, default=90, help="Retention window in days for TCO model (default: 90).")
    p.add_argument("--baseline-compression", type=float, default=3.5, help="Baseline storage compression ratio (default: 3.5x).")
    p.add_argument("--candidate-compression", type=float, default=11.5, help="TrajectDB Merkle-DAG + columnar compression ratio (default: 11.5x).")
    p.add_argument("--baseline-storage-usd-per-gb", type=float, default=0.10, help="Baseline block/NVMe storage $/GB-mo (default: 0.10).")
    p.add_argument("--candidate-storage-usd-per-gb", type=float, default=0.023, help="Candidate S3 object storage $/GB-mo (default: 0.023).")
    p.add_argument("--baseline-vcpus", type=int, default=32, help="Baseline cluster total vCPUs (default: 32).")
    p.add_argument("--candidate-vcpus", type=int, default=8, help="Candidate TrajectDB stateless vCPUs (default: 8).")
    p.add_argument("--vcpu-usd-per-hour", type=float, default=0.055, help="Cloud compute rate $/vCPU-hour (default: 0.055).")

    # Output flags
    p.add_argument("--json-out", default=None, help="Optional path to write machine-readable JSON scorecard.")
    p.add_argument("--md-out", default=None, help="Optional path to write Markdown cutover scorecard.")
    p.add_argument("--print-json", action="store_true", help="Print JSON scorecard to stdout instead of Markdown.")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_test(args)

    b_headers = parse_header_args(args.baseline_header)
    c_headers = parse_header_args(args.candidate_header)

    baseline_client = _build_client(
        args.baseline_url,
        args.baseline_protocol,
        database=args.baseline_database,
        user=args.baseline_user,
        password=args.baseline_password,
        headers=b_headers,
        timeout=args.timeout_secs,
    )
    candidate_client = _build_client(
        args.candidate_url,
        args.candidate_protocol,
        api_key=args.candidate_api_key,
        headers=c_headers,
        timeout=args.timeout_secs,
    )

    queries = (
        load_workload_file(Path(args.workload_file))
        if args.workload_file
        else list(BUILTIN_CUTOVER_SUITE)
    )

    cards, all_b, all_c, b_err, c_err = run_shadow_suite(
        baseline_client=baseline_client,
        candidate_client=candidate_client,
        queries=queries,
        iterations=args.iterations,
        warmup=args.warmup,
        float_tol=args.float_tol,
        concurrency=args.concurrency,
    )

    b_disk, _, _ = baseline_client.probe_storage_bytes()
    c_disk, c_spans, c_segs = candidate_client.probe_storage_bytes()

    storage_tco = compute_storage_and_tco(
        baseline_measured_bytes=args.baseline_storage_bytes or b_disk,
        candidate_measured_bytes=args.candidate_storage_bytes or c_disk,
        candidate_total_spans=c_spans,
        candidate_columnar_segments=c_segs,
        daily_raw_gb=args.daily_raw_gb,
        retention_days=args.retention_days,
        baseline_compression=args.baseline_compression,
        candidate_compression=args.candidate_compression,
        baseline_storage_usd_per_gb=args.baseline_storage_usd_per_gb,
        candidate_storage_usd_per_gb=args.candidate_storage_usd_per_gb,
        baseline_vcpus=args.baseline_vcpus,
        candidate_vcpus=args.candidate_vcpus,
        vcpu_usd_per_hour=args.vcpu_usd_per_hour,
    )

    payload = build_scorecard_payload(
        mode="live-shadow",
        baseline_label=f"{args.baseline_protocol} ({args.baseline_url})",
        candidate_label=f"{args.candidate_protocol} ({args.candidate_url})",
        queries=cards,
        all_b_times=all_b,
        all_c_times=all_c,
        total_b_errors=b_err,
        total_c_errors=c_err,
        storage_tco=storage_tco,
        float_tol=args.float_tol,
        min_parity_pct=args.min_parity_pct,
        max_error_delta_pct=args.max_error_delta_pct,
        min_p95_speedup=args.min_p95_speedup,
    )
    return _emit_outputs(payload, args)


if __name__ == "__main__":
    raise SystemExit(main())
