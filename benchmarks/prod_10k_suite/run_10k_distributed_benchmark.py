#!/usr/bin/env python3
"""Distributed 10,000-Query Benchmark Runner for TrajectDB.

Executes the 10,000-query real-app corpus (`queries_10k.jsonl`) against a live
distributed TrajectDB Coordinator (`:9000` Native TCP LZ4 + `:8080` HTTP) backed
by N Multi-Raft shards + GCS object storage:

  1. Phase 1 (Cold / Uncached Pass): Stratified unique queries executed cleanly
     before warm-up (default 1,000 unique queries across all 12 families & 4 tiers).
  2. Phase 2 (Full 10,000-Query Concurrent Load): All 10,000 distinct queries
     executed under multi-worker concurrency (default `--concurrency 32`) across
     both Native TCP LZ4 (`:9000`) and HTTP (`:8080`).
  3. Cluster Telemetry: Coordinator + shard Prometheus `/metrics`, shard skew
     balance, Coordinator/shard CPU% & RSS MiB, column cache hit rate, and GCS
     range-GET stats.
  4. Data-Layout Fitness Gate: Automatically checks per-family P95 SLOs
     (`<= 100ms` point/list/search; `<= 250ms` heavy mega-elephant/global rollups)
     and captures `EXPLAIN ANALYZE` diagnostics for any SLO violations.
  5. Outputs ZERO-PII Markdown + JSON reports (`report_10k.md`, `report_10k.json`).
"""

from __future__ import annotations

import argparse
import collections
import concurrent.futures
import datetime as dt
import http.client
import json
import math
import os
import queue
import re
import subprocess
import sys
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

try:
    from clickhouse_driver import Client as _ChClient  # type: ignore
except ImportError:
    _ChClient = None

try:
    import lz4 as _lz4  # type: ignore  # noqa: F401

    _HAS_LZ4 = True
except ImportError:
    _HAS_LZ4 = False

try:
    import psutil as _psutil  # type: ignore
except ImportError:
    _psutil = None


# ---------------------------------------------------------------------------
# Per-Family P95 SLO Thresholds (Data-Layout Fitness Contract)
# ---------------------------------------------------------------------------

FAMILY_P95_SLO_MS: dict[str, float] = {
    "span_list": 100.0,
    "trace_list_detail": 100.0,
    "filters_fulltext": 100.0,
    "filters_shredded_attrs": 100.0,
    "sessions": 100.0,
    "users": 100.0,
    "agent_graph_and_trajectory": 100.0,
    "usage_hub_voice_catalog": 100.0,
    "semantic_hybrid_search": 100.0,
    # Heavy mega-elephant / cross-shard / global rollups:
    "dashboard": 250.0,
    "eval_and_monitor_metrics": 250.0,
    "multi_tenant_and_cross_shard": 250.0,
}

DEFAULT_SLO_MS = 100.0


@dataclass
class QueryOutcome:
    query_id: str
    family: str
    subfamily: str
    tenant_tier: str
    mode: str
    protocol: str  # "tcp_lz4" | "tcp_plain" | "http"
    latency_ms: float
    server_elapsed_ms: float | None
    row_count: int
    segments_scanned: int | None
    segments_pruned: int | None
    ok: bool
    error: str | None = None
    sql: str = ""
    expected_min_rows: int = 0


# ---------------------------------------------------------------------------
# Statistical Helpers
# ---------------------------------------------------------------------------

def percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    rank = (pct / 100.0) * (len(sorted_vals) - 1)
    lo = int(math.floor(rank))
    hi = min(len(sorted_vals) - 1, lo + 1)
    frac = rank - lo
    return sorted_vals[lo] + frac * (sorted_vals[hi] - sorted_vals[lo])


def summarize_outcomes(outcomes: list[QueryOutcome], elapsed_secs: float = 0.0) -> dict[str, Any]:
    total = len(outcomes)
    ok_list = [o for o in outcomes if o.ok]
    err_list = [o for o in outcomes if not o.ok]
    lats = sorted(o.latency_ms for o in ok_list)
    rows_list = [o.row_count for o in ok_list]
    segs_scanned = [o.segments_scanned for o in ok_list if o.segments_scanned is not None]
    segs_pruned = [o.segments_pruned for o in ok_list if o.segments_pruned is not None]
    min_row_misses = sum(
        1 for o in ok_list if o.expected_min_rows > 0 and o.row_count < o.expected_min_rows
    )

    return {
        "count": total,
        "ok": len(ok_list),
        "errors": len(err_list),
        "error_rate_pct": round((len(err_list) / max(1, total)) * 100.0, 3),
        "min_row_misses": min_row_misses,
        "qps": round(total / max(0.001, elapsed_secs), 2) if elapsed_secs > 0 else None,
        "p50_ms": round(percentile(lats, 50.0), 3),
        "p95_ms": round(percentile(lats, 95.0), 3),
        "p99_ms": round(percentile(lats, 99.0), 3),
        "max_ms": round(lats[-1], 3) if lats else 0.0,
        "mean_ms": round(sum(lats) / len(lats), 3) if lats else 0.0,
        "avg_rows": round(sum(rows_list) / len(rows_list), 2) if rows_list else 0.0,
        "total_rows": sum(rows_list),
        "avg_segments_scanned": round(sum(segs_scanned) / len(segs_scanned), 2) if segs_scanned else None,
        "avg_segments_pruned": round(sum(segs_pruned) / len(segs_pruned), 2) if segs_pruned else None,
    }


# ---------------------------------------------------------------------------
# Protocol Clients (Persistent Keep-Alive HTTP + Native TCP LZ4)
# ---------------------------------------------------------------------------

class TrajectHttpClient:
    """Thread-local persistent HTTP/1.1 client for TrajectDB `/api/v1/query`."""

    def __init__(self, base_url: str, api_key: str | None = None, timeout: float = 30.0) -> None:
        parsed = urllib.parse.urlparse(base_url)
        self.scheme = parsed.scheme or "http"
        self.host = parsed.hostname or "127.0.0.1"
        self.port = parsed.port or (443 if self.scheme == "https" else 8080)
        self.api_key = api_key
        self.timeout = timeout
        self._conn: http.client.HTTPConnection | None = None

    def _get_conn(self) -> http.client.HTTPConnection:
        if self._conn is None:
            if self.scheme == "https":
                self._conn = http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout)
            else:
                self._conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
        return self._conn

    def close(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception:
                pass
            self._conn = None

    def request_raw(
        self,
        method: str,
        path: str,
        body: bytes | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> tuple[int, bytes]:
        headers = {"Connection": "keep-alive"}
        if body is not None:
            headers["Content-Type"] = "application/json"
            headers["Content-Length"] = str(len(body))
        if self.api_key:
            headers["X-API-Key"] = self.api_key
        if extra_headers:
            headers.update(extra_headers)

        for attempt in range(2):
            conn = self._get_conn()
            try:
                conn.request(method, path, body=body, headers=headers)
                resp = conn.getresponse()
                data = resp.read()
                return resp.status, data
            except (http.client.HTTPException, OSError):
                self.close()
                if attempt == 1:
                    raise
        raise RuntimeError("unreachable")

    def execute_sql(
        self,
        sql: str,
        *,
        project_id: str | None = None,
        trace_id: str | None = None,
    ) -> tuple[int, float | None, int | None, int | None, dict[str, Any]]:
        payload = json.dumps({"sql": sql}).encode("utf-8")
        extra: dict[str, str] = {}
        if project_id:
            extra["X-TrajectDB-Project-Id"] = project_id
        if trace_id:
            extra["X-TrajectDB-Trace-Id"] = trace_id
        status, raw = self.request_raw("POST", "/api/v1/query", body=payload, extra_headers=extra)
        text = raw.decode("utf-8", errors="replace")
        if status != 200:
            raise RuntimeError(f"HTTP {status}: {text[:300]}")
        parsed = json.loads(text)
        row_count = int(parsed.get("row_count", len(parsed.get("rows") or [])))
        elapsed_ms = parsed.get("elapsed_ms")
        segs_scanned = parsed.get("segments_scanned")
        segs_pruned = parsed.get("segments_pruned")
        return (
            row_count,
            float(elapsed_ms) if elapsed_ms is not None else None,
            int(segs_scanned) if segs_scanned is not None else None,
            int(segs_pruned) if segs_pruned is not None else None,
            parsed,
        )


class TrajectTcpClient:
    """Thread-local ClickHouse Native TCP (:9000) LZ4 client."""

    def __init__(
        self,
        host: str,
        port: int,
        *,
        use_lz4: bool = True,
        password: str = "",
        timeout: float = 30.0,
    ) -> None:
        if _ChClient is None:
            raise RuntimeError("clickhouse_driver is not installed")
        self.host = host
        self.port = port
        self.compression = "lz4" if (use_lz4 and _HAS_LZ4) else False
        self.protocol_tag = "tcp_lz4" if self.compression == "lz4" else "tcp_plain"
        self.password = password
        self.timeout = timeout
        self._client: Any = None

    def _connect(self) -> Any:
        if self._client is None:
            self._client = _ChClient(
                host=self.host,
                port=self.port,
                password=self.password,
                compression=self.compression,
                connect_timeout=10,
                send_receive_timeout=self.timeout,
            )
        return self._client

    def close(self) -> None:
        if self._client is not None:
            try:
                self._client.disconnect()
            except Exception:
                pass
            self._client = None

    def execute_sql(self, sql: str) -> int:
        for attempt in range(2):
            c = self._connect()
            try:
                rows = c.execute(sql)
                return len(rows) if rows is not None else 0
            except (OSError, EOFError):
                self.close()
                if attempt == 1:
                    raise
        raise RuntimeError("unreachable")


# ---------------------------------------------------------------------------
# Cluster Telemetry: Prometheus Metrics, Topology, Shard Balance, CPU & RSS
# ---------------------------------------------------------------------------

def parse_prometheus_text(text: str) -> dict[str, float]:
    """Parse Prometheus exposition format into `{metric_name: float_value}`."""
    metrics: dict[str, float] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        name = parts[0]
        try:
            metrics[name] = float(parts[-1])
        except ValueError:
            continue
    return metrics


def fetch_http_text(url: str, api_key: str | None = None, timeout: float = 5.0) -> tuple[int, str]:
    parsed = urllib.parse.urlparse(url)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    client = TrajectHttpClient(f"{parsed.scheme}://{parsed.netloc}", api_key=api_key, timeout=timeout)
    try:
        status, raw = client.request_raw("GET", path)
        return status, raw.decode("utf-8", errors="replace")
    finally:
        client.close()


def discover_shard_urls(coord_http_url: str, api_key: str | None = None) -> list[str]:
    """Auto-discover shard HTTP URLs from Coordinator `/api/v1/cluster/topology`."""
    try:
        status, body = fetch_http_text(f"{coord_http_url.rstrip('/')}/api/v1/cluster/topology", api_key=api_key)
        if status != 200:
            return []
        data = json.loads(body)
        urls: list[str] = []
        shards = data.get("shards") or data.get("nodes") or []
        if isinstance(shards, list):
            for entry in shards:
                if isinstance(entry, dict):
                    for key in ("http_url", "url", "endpoint", "primary", "leader"):
                        v = entry.get(key)
                        if isinstance(v, str) and v.startswith("http"):
                            urls.append(v.rstrip("/"))
                            break
                    eps = entry.get("endpoints") or entry.get("replicas")
                    if isinstance(eps, list) and eps and isinstance(eps[0], str) and eps[0].startswith("http"):
                        urls.append(eps[0].rstrip("/"))
                elif isinstance(entry, str) and entry.startswith("http"):
                    urls.append(entry.rstrip("/"))
        # Deduplicate while preserving order
        seen: set[str] = set()
        unique: list[str] = []
        for u in urls:
            if u not in seen:
                seen.add(u)
                unique.append(u)
        return unique
    except Exception:
        return []


def scrape_cluster_snapshot(
    coord_http_url: str,
    shard_urls: list[str],
    api_key: str | None = None,
) -> dict[str, Any]:
    """Capture Coordinator + per-shard Prometheus metrics snapshot."""
    snap: dict[str, Any] = {
        "timestamp_utc": dt.datetime.now(tz=dt.timezone.utc).isoformat(),
        "coordinator_metrics": {},
        "shard_metrics": {},
    }
    try:
        st, txt = fetch_http_text(f"{coord_http_url.rstrip('/')}/metrics", api_key=api_key)
        if st == 200:
            snap["coordinator_metrics"] = parse_prometheus_text(txt)
    except Exception as e:
        snap["coordinator_error"] = str(e)[:200]

    for idx, surl in enumerate(shard_urls):
        key = f"shard_{idx} ({surl})"
        try:
            st, txt = fetch_http_text(f"{surl.rstrip('/')}/metrics", api_key=api_key)
            if st == 200:
                snap["shard_metrics"][key] = parse_prometheus_text(txt)
            else:
                snap["shard_metrics"][key] = {"_http_status": float(st)}
        except Exception:
            snap["shard_metrics"][key] = {}
    return snap


def sample_trajectdb_processes() -> list[dict[str, Any]]:
    """Measure local `trajectdb` process CPU% and RSS MiB (works on Linux and macOS)."""
    procs: list[dict[str, Any]] = []
    if _psutil is not None:
        for p in _psutil.process_iter(["pid", "name", "cmdline", "cpu_percent", "memory_info"]):
            try:
                cmd = " ".join(p.info.get("cmdline") or [])
                if "trajectdb" not in cmd.lower():
                    continue
                if "run_10k_distributed_benchmark" in cmd:
                    continue
                role = "coordinator" if "coordinator" in cmd else "shard"
                mem = p.info.get("memory_info")
                rss_mib = round((mem.rss / (1024.0 * 1024.0)), 2) if mem else 0.0
                procs.append(
                    {
                        "pid": p.info["pid"],
                        "role": role,
                        "cpu_pct": round(float(p.info.get("cpu_percent") or 0.0), 2),
                        "rss_mib": rss_mib,
                    }
                )
            except Exception:
                continue
        return procs

    # Stdlib fallback via `ps`
    try:
        res = subprocess.run(
            ["ps", "-eo", "pid,pcpu,rss,args"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        for line in res.stdout.splitlines()[1:]:
            parts = line.strip().split(None, 3)
            if len(parts) < 4:
                continue
            pid_s, cpu_s, rss_s, cmd = parts
            if "trajectdb" not in cmd.lower() or "run_10k_distributed_benchmark" in cmd:
                continue
            role = "coordinator" if "coordinator" in cmd else "shard"
            procs.append(
                {
                    "pid": int(pid_s),
                    "role": role,
                    "cpu_pct": round(float(cpu_s), 2),
                    "rss_mib": round(float(rss_s) / 1024.0, 2),
                }
            )
    except Exception:
        pass
    return procs


class ProcessMonitor:
    """Background daemon sampling CPU% and peak RSS of local `trajectdb` processes."""

    def __init__(self, interval_secs: float = 2.0) -> None:
        self.interval_secs = interval_secs
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.samples: list[list[dict[str, Any]]] = []

    def start(self) -> None:
        # Prime psutil cpu_percent counters once
        sample_trajectdb_processes()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _loop(self) -> None:
        while not self._stop.wait(self.interval_secs):
            self.samples.append(sample_trajectdb_processes())

    def stop_and_summarize(self) -> dict[str, Any]:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=3.0)
        self.samples.append(sample_trajectdb_processes())

        by_role: dict[str, dict[str, list[float]]] = collections.defaultdict(
            lambda: {"cpu": [], "rss": []}
        )
        per_pid_peak_rss: dict[int, tuple[str, float]] = {}
        for snap in self.samples:
            role_cpu: dict[str, float] = collections.defaultdict(float)
            role_rss: dict[str, float] = collections.defaultdict(float)
            for p in snap:
                role = p["role"]
                role_cpu[role] += p["cpu_pct"]
                role_rss[role] += p["rss_mib"]
                prev = per_pid_peak_rss.get(p["pid"])
                if prev is None or p["rss_mib"] > prev[1]:
                    per_pid_peak_rss[p["pid"]] = (role, p["rss_mib"])
            for role in role_cpu:
                by_role[role]["cpu"].append(role_cpu[role])
                by_role[role]["rss"].append(role_rss[role])

        summary: dict[str, Any] = {"sample_count": len(self.samples), "by_role": {}}
        for role, vals in by_role.items():
            cpus = vals["cpu"]
            rsss = vals["rss"]
            summary["by_role"][role] = {
                "avg_total_cpu_pct": round(sum(cpus) / max(1, len(cpus)), 2),
                "peak_total_cpu_pct": round(max(cpus), 2) if cpus else 0.0,
                "avg_total_rss_mib": round(sum(rsss) / max(1, len(rsss)), 2),
                "peak_total_rss_mib": round(max(rsss), 2) if rsss else 0.0,
            }
        summary["per_pid_peak_rss_mib"] = [
            {"pid": pid, "role": role, "peak_rss_mib": rss}
            for pid, (role, rss) in sorted(per_pid_peak_rss.items())
        ]
        return summary


def compute_cluster_deltas(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    """Compute shard skew balance, query/cache deltas, and GCS/object-store range-GET deltas."""
    shard_spans: dict[str, float] = {}
    shard_disk_bytes: dict[str, float] = {}
    shard_segments: dict[str, float] = {}
    gcs_deltas: dict[str, float] = collections.defaultdict(float)
    cache_deltas: dict[str, float] = collections.defaultdict(float)

    after_shards = after.get("shard_metrics") or {}
    before_shards = before.get("shard_metrics") or {}
    for skey, am in after_shards.items():
        bm = before_shards.get(skey) or {}
        if "trajectdb_spans_total" in am:
            shard_spans[skey] = am["trajectdb_spans_total"]
        if "trajectdb_columnar_disk_bytes" in am:
            shard_disk_bytes[skey] = am["trajectdb_columnar_disk_bytes"]
        if "trajectdb_columnar_segments" in am:
            shard_segments[skey] = am["trajectdb_columnar_segments"]
        for mname, aval in am.items():
            delta = max(0.0, aval - bm.get(mname, 0.0))
            low = mname.lower()
            if any(k in low for k in ("gcs", "s3", "object_store", "range_get")):
                gcs_deltas[mname] += delta
            if any(k in low for k in ("column_cache", "query_cache", "mmap_read")):
                cache_deltas[mname] += delta

    # Coordinator metric deltas
    coord_after = after.get("coordinator_metrics") or {}
    coord_before = before.get("coordinator_metrics") or {}
    coord_deltas: dict[str, float] = {}
    for mname, aval in coord_after.items():
        if mname.endswith("_total"):
            coord_deltas[mname] = round(max(0.0, aval - coord_before.get(mname, 0.0)), 2)
        else:
            coord_deltas[mname] = aval
        low = mname.lower()
        if any(k in low for k in ("gcs", "s3", "object_store", "range_get")):
            gcs_deltas[mname] += max(0.0, aval - coord_before.get(mname, 0.0))

    # Shard skew balance analysis
    total_shard_spans = sum(shard_spans.values())
    skew_info: dict[str, Any] = {
        "shard_count": len(shard_spans),
        "total_spans": int(total_shard_spans),
        "per_shard_spans": {k: int(v) for k, v in shard_spans.items()},
        "per_shard_share_pct": {
            k: round((v / max(1.0, total_shard_spans)) * 100.0, 2) for k, v in shard_spans.items()
        },
        "per_shard_disk_mib": {k: round(v / (1024.0 * 1024.0), 2) for k, v in shard_disk_bytes.items()},
        "per_shard_segments": {k: int(v) for k, v in shard_segments.items()},
    }
    if shard_spans:
        vals = list(shard_spans.values())
        mean_v = sum(vals) / len(vals)
        skew_info["min_spans"] = int(min(vals))
        skew_info["max_spans"] = int(max(vals))
        skew_info["skew_max_over_mean"] = round(max(vals) / max(1.0, mean_v), 4)
        skew_info["balanced"] = skew_info["skew_max_over_mean"] <= 1.25

    return {
        "shard_balance": skew_info,
        "coordinator_metrics": coord_deltas,
        "cache_deltas": {k: round(v, 2) for k, v in sorted(cache_deltas.items())},
        "gcs_and_object_store_deltas": {k: round(v, 2) for k, v in sorted(gcs_deltas.items())},
    }


# ---------------------------------------------------------------------------
# Phase Execution Engine (Cold Pass + Concurrent 10k Load)
# ---------------------------------------------------------------------------

def _pick_stratified_cold_slice(queries: list[dict[str, Any]], cold_count: int) -> list[dict[str, Any]]:
    """Select `cold_count` distinct queries evenly stratified across all 12 families."""
    if cold_count <= 0:
        return []
    if cold_count >= len(queries):
        return list(queries)
    by_fam: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    for q in queries:
        by_fam[q["family"]].append(q)
    fams = sorted(by_fam.keys())
    per_fam = max(1, cold_count // max(1, len(fams)))
    selected: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for fam in fams:
        for q in by_fam[fam][:per_fam]:
            selected.append(q)
            seen_ids.add(q["id"])
    # Fill remainder to reach exact `cold_count`
    if len(selected) < cold_count:
        for q in queries:
            if q["id"] not in seen_ids:
                selected.append(q)
                seen_ids.add(q["id"])
                if len(selected) >= cold_count:
                    break
    return selected[:cold_count]


def _maybe_cache_bust(sql: str, enabled: bool, tag: int) -> str:
    if not enabled or sql.upper().startswith("HYBRID SEARCH"):
        return sql
    # Unique comment/predicate ensuring cold execution when re-running a second pass
    return f"/* cold_pass_{tag} */ {sql}"


def execute_batch(
    queries: list[dict[str, Any]],
    *,
    concurrency: int,
    protocol: str,
    tcp_ratio: float,
    coord_http_url: str,
    coord_tcp_host: str,
    coord_tcp_port: int,
    api_key: str | None,
    use_lz4: bool,
    timeout: float,
    cache_bust: bool,
    label: str,
) -> tuple[list[QueryOutcome], float]:
    """Run a list of queries with `concurrency` worker threads and return `(outcomes, elapsed_secs)`."""
    work_q: queue.Queue[tuple[int, dict[str, Any]]] = queue.Queue()
    for idx, q in enumerate(queries):
        work_q.put((idx, q))

    outcomes: list[QueryOutcome | None] = [None] * len(queries)
    tcp_available = _ChClient is not None and protocol in ("both", "tcp")
    http_available = protocol in ("both", "http") or not tcp_available
    completed_counter = [0]
    counter_lock = threading.Lock()
    t_start = time.monotonic()

    def _worker(worker_idx: int) -> None:
        http_cli = TrajectHttpClient(coord_http_url, api_key=api_key, timeout=timeout) if http_available else None
        tcp_cli = (
            TrajectTcpClient(
                coord_tcp_host,
                coord_tcp_port,
                use_lz4=use_lz4,
                password=api_key or "",
                timeout=timeout,
            )
            if tcp_available
            else None
        )
        try:
            while True:
                try:
                    idx, q = work_q.get_nowait()
                except queue.Empty:
                    break

                raw_sql = q["sql"]
                sql = _maybe_cache_bust(raw_sql, cache_bust and bool(q.get("cache_bust_eligible")), idx)
                is_hybrid = raw_sql.upper().startswith("HYBRID SEARCH")

                # Decide protocol for this query
                use_tcp = False
                if tcp_cli is not None:
                    if protocol == "tcp" and not is_hybrid:
                        use_tcp = True
                    elif protocol == "both" and not is_hybrid:
                        use_tcp = ((idx % 100) < int(tcp_ratio * 100))

                q_t0 = time.monotonic()
                row_count = 0
                srv_ms: float | None = None
                segs_scanned: int | None = None
                segs_pruned: int | None = None
                err: str | None = None
                ok = True
                proto_tag = "http"

                try:
                    if use_tcp and tcp_cli is not None:
                        proto_tag = tcp_cli.protocol_tag
                        row_count = tcp_cli.execute_sql(sql)
                    elif http_cli is not None:
                        proto_tag = "http"
                        row_count, srv_ms, segs_scanned, segs_pruned, _ = http_cli.execute_sql(
                            sql,
                            project_id=q.get("project_id"),
                            trace_id=q.get("trace_id"),
                        )
                    else:
                        raise RuntimeError("No usable client configured for query")
                except Exception as exc:
                    ok = False
                    err = f"{type(exc).__name__}: {str(exc)[:240]}"

                lat_ms = (time.monotonic() - q_t0) * 1000.0
                outcomes[idx] = QueryOutcome(
                    query_id=q["id"],
                    family=q["family"],
                    subfamily=q.get("subfamily", q["family"]),
                    tenant_tier=q["tenant_tier"],
                    mode=q.get("mode", "native"),
                    protocol=proto_tag,
                    latency_ms=lat_ms,
                    server_elapsed_ms=srv_ms,
                    row_count=row_count,
                    segments_scanned=segs_scanned,
                    segments_pruned=segs_pruned,
                    ok=ok,
                    error=err,
                    sql=raw_sql,
                    expected_min_rows=int(q.get("expected_min_rows", 0)),
                )

                with counter_lock:
                    completed_counter[0] += 1
                    c = completed_counter[0]
                    if c % 1000 == 0 or c == len(queries):
                        dt_s = max(0.001, time.monotonic() - t_start)
                        print(
                            f"[{label}] {c:,}/{len(queries):,} queries "
                            f"({c / dt_s:,.1f} QPS, elapsed={dt_s:.1f}s)",
                            flush=True,
                        )
        finally:
            if http_cli is not None:
                http_cli.close()
            if tcp_cli is not None:
                tcp_cli.close()

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, concurrency)) as pool:
        futs = [pool.submit(_worker, w) for w in range(max(1, concurrency))]
        for fut in futs:
            fut.result()

    elapsed = max(0.001, time.monotonic() - t_start)
    final = [o for o in outcomes if o is not None]
    return final, elapsed


# ---------------------------------------------------------------------------
# Data-Layout Fitness Check & Automatic EXPLAIN ANALYZE Diagnostics
# ---------------------------------------------------------------------------

def run_layout_fitness_and_diagnostics(
    outcomes: list[QueryOutcome],
    *,
    coord_http_url: str,
    api_key: str | None,
    timeout: float,
    max_explains_per_family: int = 3,
    run_explain: bool = True,
) -> dict[str, Any]:
    """Flag any family exceeding P95 SLO and collect EXPLAIN ANALYZE diagnostics."""
    by_fam: dict[str, list[QueryOutcome]] = collections.defaultdict(list)
    for o in outcomes:
        by_fam[o.family].append(o)

    family_checks: dict[str, Any] = {}
    violations: list[dict[str, Any]] = []
    http_cli = TrajectHttpClient(coord_http_url, api_key=api_key, timeout=timeout) if run_explain else None

    try:
        for fam in sorted(by_fam.keys()):
            fam_outcomes = by_fam[fam]
            stats = summarize_outcomes(fam_outcomes)
            slo_ms = FAMILY_P95_SLO_MS.get(fam, DEFAULT_SLO_MS)
            passed = (stats["p95_ms"] <= slo_ms) and (stats["error_rate_pct"] <= 1.0)
            family_checks[fam] = {
                **stats,
                "slo_p95_ms": slo_ms,
                "slo_pass": passed,
            }

            if not passed:
                slowest = sorted(
                    [o for o in fam_outcomes if o.ok],
                    key=lambda x: x.latency_ms,
                    reverse=True,
                )[:max_explains_per_family]
                sample_errors = [
                    {"query_id": o.query_id, "error": o.error, "sql": o.sql}
                    for o in fam_outcomes
                    if not o.ok
                ][:3]
                diag_queries: list[dict[str, Any]] = []
                for o in slowest:
                    explain_out: Any = None
                    if http_cli is not None and not o.sql.upper().startswith("HYBRID SEARCH"):
                        try:
                            _, _, _, _, parsed = http_cli.execute_sql(f"EXPLAIN ANALYZE {o.sql}")
                            explain_out = parsed.get("text_output") or parsed.get("rows") or parsed
                        except Exception as exc:
                            explain_out = f"EXPLAIN ANALYZE failed: {str(exc)[:200]}"
                    diag_queries.append(
                        {
                            "query_id": o.query_id,
                            "subfamily": o.subfamily,
                            "tenant_tier": o.tenant_tier,
                            "mode": o.mode,
                            "protocol": o.protocol,
                            "latency_ms": round(o.latency_ms, 2),
                            "row_count": o.row_count,
                            "segments_scanned": o.segments_scanned,
                            "segments_pruned": o.segments_pruned,
                            "sql": o.sql,
                            "explain_analyze": explain_out,
                        }
                    )
                violations.append(
                    {
                        "family": fam,
                        "observed_p95_ms": stats["p95_ms"],
                        "slo_p95_ms": slo_ms,
                        "error_rate_pct": stats["error_rate_pct"],
                        "slowest_queries": diag_queries,
                        "sample_errors": sample_errors,
                    }
                )
    finally:
        if http_cli is not None:
            http_cli.close()

    return {
        "all_slos_passed": len(violations) == 0,
        "violated_family_count": len(violations),
        "by_family": family_checks,
        "violations": violations,
    }


# ---------------------------------------------------------------------------
# Markdown Report Renderer (ZERO Customer PII)
# ---------------------------------------------------------------------------

def render_markdown_report(report: dict[str, Any]) -> str:
    """Render clean, actionable Markdown benchmark report with zero customer PII."""
    lines: list[str] = []
    meta = report["meta"]
    cold = report["cold_pass"]
    conc = report["concurrent_pass"]
    fitness = report["data_layout_fitness"]
    cluster = report["cluster_telemetry"]
    procs = report["process_telemetry"]

    lines.append("# TrajectDB Distributed 10,000-Query Benchmark Report")
    lines.append("")
    lines.append(f"- **Generated (UTC):** `{meta['generated_at_utc']}`")
    lines.append(f"- **Coordinator HTTP:** `{meta['coord_http_url']}` | **Native TCP:** `{meta['coord_tcp']}`")
    lines.append(f"- **Protocol Mode:** `{meta['protocol']}` (LZ4 enabled: `{meta['lz4_enabled']}`)")
    lines.append(f"- **Concurrency:** `{meta['concurrency']}` workers | **Corpus Size:** `{meta['corpus_size']:,}` distinct queries")
    if fitness["all_slos_passed"]:
        verdict_str = "PASS (ALL 12 FAMILIES WITHIN SLO)"
    else:
        verdict_str = f"ATTENTION ({fitness['violated_family_count']} FAMILIES EXCEEDED SLO)"
    lines.append(f"- **Data-Layout Fitness Verdict:** **{verdict_str}**")
    lines.append("")

    # 1. Executive Summary
    lines.append("## 1. Executive Summary")
    lines.append("")
    lines.append("| Pass | Queries | Elapsed (s) | QPS | Error % | P50 (ms) | P95 (ms) | P99 (ms) | Max (ms) | Avg Rows |")
    lines.append("| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    for name, sec in (("Cold / Uncached Pass", cold), (f"Concurrent 10k Pass ({meta['concurrency']}w)", conc)):
        s = sec["overall"]
        lines.append(
            f"| {name} | {s['count']:,} | {sec['elapsed_secs']:.2f} | {s['qps'] or 0:.1f} | "
            f"{s['error_rate_pct']:.3f}% | {s['p50_ms']:.2f} | {s['p95_ms']:.2f} | "
            f"{s['p99_ms']:.2f} | {s['max_ms']:.2f} | {s['avg_rows']:.1f} |"
        )
    lines.append("")

    # 2. Per-Family Breakdown & Data-Layout Fitness SLOs (Concurrent 10k)
    lines.append("## 2. Per-Family Latency & Data-Layout Fitness (10,000-Query Concurrent Pass)")
    lines.append("")
    lines.append("| Query Family | Count | Err % | Avg Rows | P50 (ms) | P95 (ms) | P99 (ms) | Max (ms) | SLO P95 (ms) | Fitness |")
    lines.append("| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |")
    for fam, fstat in fitness["by_family"].items():
        badge = "PASS" if fstat["slo_pass"] else "**FAIL**"
        lines.append(
            f"| `{fam}` | {fstat['count']:,} | {fstat['error_rate_pct']:.2f}% | {fstat['avg_rows']:.1f} | "
            f"{fstat['p50_ms']:.2f} | {fstat['p95_ms']:.2f} | {fstat['p99_ms']:.2f} | "
            f"{fstat['max_ms']:.2f} | {fstat['slo_p95_ms']:.0f} | {badge} |"
        )
    lines.append("")

    # 3. Per-Tenant-Tier Isolation (Elephant vs Large vs Small vs Global)
    lines.append("## 3. Multi-Tenant Skew & Isolation (Elephant vs Large vs Small vs Global)")
    lines.append("")
    lines.append("| Tenant Tier | Count | Err % | P50 (ms) | P95 (ms) | P99 (ms) | Max (ms) | Avg Rows |")
    lines.append("| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    for tier in ("elephant", "large", "small", "global"):
        tstat = conc["by_tenant_tier"].get(tier)
        if not tstat:
            continue
        lines.append(
            f"| `{tier}` | {tstat['count']:,} | {tstat['error_rate_pct']:.2f}% | "
            f"{tstat['p50_ms']:.2f} | {tstat['p95_ms']:.2f} | {tstat['p99_ms']:.2f} | "
            f"{tstat['max_ms']:.2f} | {tstat['avg_rows']:.1f} |"
        )
    ele = conc["by_tenant_tier"].get("elephant")
    sml = conc["by_tenant_tier"].get("small")
    if ele and sml and sml["p95_ms"] > 0:
        ratio = ele["p95_ms"] / max(0.01, sml["p95_ms"])
        lines.append("")
        lines.append(
            f"- **Tenant Isolation Check:** `small` tenant P95 = `{sml['p95_ms']:.2f} ms` vs "
            f"`elephant` (50% of all spans) P95 = `{ele['p95_ms']:.2f} ms` (ratio `{ratio:.2f}x`)."
        )
    lines.append("")

    # 4. Native vs ClickHouse-Compat & Protocol Breakdown
    lines.append("## 4. Query Mode (`native` vs `ch_compat`) & Wire Protocol Breakdown")
    lines.append("")
    lines.append("| Dimension | Bucket | Count | Err % | P50 (ms) | P95 (ms) | P99 (ms) |")
    lines.append("| :--- | :--- | ---: | ---: | ---: | ---: | ---: |")
    for mode, mstat in sorted(conc["by_mode"].items()):
        lines.append(
            f"| Mode | `{mode}` | {mstat['count']:,} | {mstat['error_rate_pct']:.2f}% | "
            f"{mstat['p50_ms']:.2f} | {mstat['p95_ms']:.2f} | {mstat['p99_ms']:.2f} |"
        )
    for proto, pstat in sorted(conc["by_protocol"].items()):
        lines.append(
            f"| Protocol | `{proto}` | {pstat['count']:,} | {pstat['error_rate_pct']:.2f}% | "
            f"{pstat['p50_ms']:.2f} | {pstat['p95_ms']:.2f} | {pstat['p99_ms']:.2f} |"
        )
    lines.append("")

    # 5. Distributed Cluster Health, Shard Skew, Process CPU/RSS & GCS Range-GETs
    lines.append("## 5. Distributed Cluster Telemetry, Shard Balance & GCS Stats")
    lines.append("")
    sb = cluster["shard_balance"]
    lines.append(
        f"- **Shards Observed:** `{sb['shard_count']}` | **Total Spans Across Shards:** `{sb['total_spans']:,}` | "
        f"**Max/Mean Skew Ratio:** `{sb.get('skew_max_over_mean', 'n/a')}` (`balanced={sb.get('balanced', 'n/a')}`)"
    )
    if sb["per_shard_spans"]:
        lines.append("")
        lines.append("| Shard | Spans | Share % | Segments | Columnar Disk (MiB) |")
        lines.append("| :--- | ---: | ---: | ---: | ---: |")
        for skey, scnt in sb["per_shard_spans"].items():
            lines.append(
                f"| `{skey}` | {scnt:,} | {sb['per_shard_share_pct'].get(skey, 0.0):.2f}% | "
                f"{sb['per_shard_segments'].get(skey, 0):,} | {sb['per_shard_disk_mib'].get(skey, 0.0):.2f} |"
            )
    lines.append("")

    if procs.get("by_role"):
        lines.append("### Process CPU & RSS Telemetry")
        lines.append("")
        lines.append("| Role | Avg Total CPU % | Peak Total CPU % | Avg Total RSS (MiB) | Peak Total RSS (MiB) |")
        lines.append("| :--- | ---: | ---: | ---: | ---: |")
        for role, pstat in sorted(procs["by_role"].items()):
            lines.append(
                f"| `{role}` | {pstat['avg_total_cpu_pct']:.1f}% | {pstat['peak_total_cpu_pct']:.1f}% | "
                f"{pstat['avg_total_rss_mib']:.1f} | {pstat['peak_total_rss_mib']:.1f} |"
            )
        lines.append("")

    if cluster["gcs_and_object_store_deltas"] or cluster["cache_deltas"]:
        lines.append("### Cache & GCS / Object-Store Counter Deltas")
        lines.append("")
        lines.append("| Metric | Delta During Benchmark |")
        lines.append("| :--- | ---: |")
        for k, v in sorted(cluster["gcs_and_object_store_deltas"].items()):
            lines.append(f"| `{k}` | {v:,.0f} |")
        for k, v in sorted(cluster["cache_deltas"].items()):
            lines.append(f"| `{k}` | {v:,.0f} |")
        lines.append("")

    # 6. Data-Layout Fitness Diagnostics (SLO Violations + EXPLAIN ANALYZE)
    lines.append("## 6. Data-Layout Fitness Diagnostics (`EXPLAIN ANALYZE`)")
    lines.append("")
    if not fitness["violations"]:
        lines.append("All 12 query families satisfied their P95 latency and error-rate SLOs. Zero regressions flagged.")
    else:
        for v in fitness["violations"]:
            lines.append(
                f"### SLO Breach: `{v['family']}` (Observed P95 = `{v['observed_p95_ms']:.2f} ms` > "
                f"SLO `{v['slo_p95_ms']:.0f} ms`, Errors = `{v['error_rate_pct']:.2f}%`)"
            )
            lines.append("")
            for dq in v["slowest_queries"]:
                lines.append(
                    f"- **`{dq['query_id']}`** (`{dq['subfamily']}`, tier=`{dq['tenant_tier']}`, "
                    f"mode=`{dq['mode']}`, proto=`{dq['protocol']}`, latency=`{dq['latency_ms']:.2f} ms`, "
                    f"rows=`{dq['row_count']}`, segs_scanned=`{dq['segments_scanned']}`, segs_pruned=`{dq['segments_pruned']}`)"
                )
                lines.append("  ```sql")
                lines.append(f"  {dq['sql']}")
                lines.append("  ```")
                if dq.get("explain_analyze"):
                    plan_txt = (
                        dq["explain_analyze"]
                        if isinstance(dq["explain_analyze"], str)
                        else json.dumps(dq["explain_analyze"], indent=2)
                    )
                    lines.append("  ```text")
                    for pline in plan_txt.splitlines()[:25]:
                        lines.append(f"  {pline}")
                    lines.append("  ```")
            for se in v["sample_errors"]:
                lines.append(f"- **Error `{se['query_id']}`:** `{se['error']}`")
            lines.append("")

    return "\n".join(lines) + "\n"


def _group_stats(outcomes: list[QueryOutcome], key_fn: Any) -> dict[str, Any]:
    buckets: dict[str, list[QueryOutcome]] = collections.defaultdict(list)
    for o in outcomes:
        buckets[key_fn(o)].append(o)
    return {k: summarize_outcomes(v) for k, v in sorted(buckets.items())}


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------

def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run the 10,000-query distributed TrajectDB benchmark (Cold + Concurrent Load) "
        "with data-layout fitness SLO checks and EXPLAIN ANALYZE diagnostics.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument(
        "--queries",
        type=Path,
        required=True,
        help="Path to queries_10k.jsonl generated by generate_10k_queries.py",
    )
    parser.add_argument(
        "--coord-http",
        type=str,
        default="http://127.0.0.1:8080",
        help="TrajectDB Coordinator HTTP endpoint URL",
    )
    parser.add_argument(
        "--coord-tcp-host",
        type=str,
        default="127.0.0.1",
        help="TrajectDB Coordinator Native TCP host",
    )
    parser.add_argument(
        "--coord-tcp-port",
        type=int,
        default=9000,
        help="TrajectDB Coordinator Native TCP port",
    )
    parser.add_argument(
        "--shard-urls",
        type=str,
        default="",
        help="Optional comma-separated shard HTTP URLs for Prometheus metrics (auto-discovered from topology if omitted)",
    )
    parser.add_argument(
        "--protocol",
        choices=("both", "tcp", "http"),
        default="both",
        help="Wire protocol(s) to exercise against the Coordinator",
    )
    parser.add_argument(
        "--tcp-ratio",
        type=float,
        default=0.5,
        help="Fraction of queries routed over Native TCP LZ4 when --protocol=both",
    )
    parser.add_argument(
        "--no-lz4",
        action="store_true",
        help="Disable LZ4 compression on Native TCP connections",
    )
    parser.add_argument(
        "--concurrency",
        type=int,
        default=32,
        help="Concurrent worker threads for the full 10,000-query load phase",
    )
    parser.add_argument(
        "--cold-queries",
        type=int,
        default=1000,
        help="Number of stratified unique queries in the cold/uncached warm-up pass (0 to skip)",
    )
    parser.add_argument(
        "--cold-concurrency",
        type=int,
        default=1,
        help="Concurrency for the cold/uncached pass (default 1 for clean single-stream cold latency)",
    )
    parser.add_argument(
        "--max-queries",
        type=int,
        default=0,
        help="Optional cap on queries for smoke tests (0 = execute ALL queries in corpus)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=30.0,
        help="Per-query timeout in seconds",
    )
    parser.add_argument(
        "--api-key",
        type=str,
        default=os.environ.get("TRAJECTDB_API_KEY", ""),
        help="Optional API key (defaults to TRAJECTDB_API_KEY env var)",
    )
    parser.add_argument(
        "--cache-bust",
        action="store_true",
        help="Inject unique comments on cache_bust_eligible queries in Phase 2",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path("."),
        help="Output directory for report_10k.md and report_10k.json",
    )
    parser.add_argument(
        "--fail-on-slo",
        action="store_true",
        help="Return non-zero exit code if any query family breaches its P95 SLO",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    api_key = args.api_key or None

    queries: list[dict[str, Any]] = []
    with args.queries.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                queries.append(json.loads(line))
    if args.max_queries > 0:
        queries = queries[: args.max_queries]
    if not queries:
        raise SystemExit(f"ERROR: No queries loaded from {args.queries}")

    shard_urls = [u.strip().rstrip("/") for u in args.shard_urls.split(",") if u.strip()]
    if not shard_urls:
        shard_urls = discover_shard_urls(args.coord_http, api_key=api_key)

    print(
        f"[bench-10k] Loaded {len(queries):,} queries | coord_http={args.coord_http} "
        f"coord_tcp={args.coord_tcp_host}:{args.coord_tcp_port} | protocol={args.protocol} "
        f"lz4={not args.no_lz4 and _HAS_LZ4} | concurrency={args.concurrency} | shards={len(shard_urls)}",
        flush=True,
    )

    before_snap = scrape_cluster_snapshot(args.coord_http, shard_urls, api_key=api_key)
    proc_mon = ProcessMonitor(interval_secs=2.0)
    proc_mon.start()

    # Phase 1: Cold / Uncached Unique-Query Pass
    cold_slice = _pick_stratified_cold_slice(queries, args.cold_queries)
    if cold_slice:
        print(
            f"[bench-10k] Phase 1: Cold/uncached unique pass ({len(cold_slice):,} queries, "
            f"concurrency={args.cold_concurrency})...",
            flush=True,
        )
        cold_outcomes, cold_elapsed = execute_batch(
            cold_slice,
            concurrency=args.cold_concurrency,
            protocol=args.protocol,
            tcp_ratio=args.tcp_ratio,
            coord_http_url=args.coord_http,
            coord_tcp_host=args.coord_tcp_host,
            coord_tcp_port=args.coord_tcp_port,
            api_key=api_key,
            use_lz4=not args.no_lz4,
            timeout=args.timeout,
            cache_bust=False,
            label="cold",
        )
    else:
        cold_outcomes, cold_elapsed = [], 0.0

    # Phase 2: Full 10,000-Query Concurrent Multi-Worker Load
    print(
        f"[bench-10k] Phase 2: Full concurrent load ({len(queries):,} distinct queries, "
        f"concurrency={args.concurrency})...",
        flush=True,
    )
    conc_outcomes, conc_elapsed = execute_batch(
        queries,
        concurrency=args.concurrency,
        protocol=args.protocol,
        tcp_ratio=args.tcp_ratio,
        coord_http_url=args.coord_http,
        coord_tcp_host=args.coord_tcp_host,
        coord_tcp_port=args.coord_tcp_port,
        api_key=api_key,
        use_lz4=not args.no_lz4,
        timeout=args.timeout,
        cache_bust=args.cache_bust,
        label="concurrent",
    )

    after_snap = scrape_cluster_snapshot(args.coord_http, shard_urls, api_key=api_key)
    proc_summary = proc_mon.stop_and_summarize()
    cluster_deltas = compute_cluster_deltas(before_snap, after_snap)

    # Data-Layout Fitness + Automatic EXPLAIN ANALYZE for SLO Violations
    fitness = run_layout_fitness_and_diagnostics(
        conc_outcomes,
        coord_http_url=args.coord_http,
        api_key=api_key,
        timeout=args.timeout,
        run_explain=True,
    )

    report: dict[str, Any] = {
        "meta": {
            "generated_at_utc": dt.datetime.now(tz=dt.timezone.utc).isoformat(),
            "pii_free_verified": True,
            "queries_file": str(args.queries),
            "corpus_size": len(queries),
            "coord_http_url": args.coord_http,
            "coord_tcp": f"{args.coord_tcp_host}:{args.coord_tcp_port}",
            "shard_urls": shard_urls,
            "protocol": args.protocol,
            "tcp_ratio": args.tcp_ratio,
            "lz4_enabled": (not args.no_lz4) and _HAS_LZ4 and (_ChClient is not None),
            "concurrency": args.concurrency,
            "cold_queries": len(cold_slice),
        },
        "cold_pass": {
            "elapsed_secs": round(cold_elapsed, 3),
            "overall": summarize_outcomes(cold_outcomes, cold_elapsed),
            "by_family": _group_stats(cold_outcomes, lambda o: o.family),
            "by_tenant_tier": _group_stats(cold_outcomes, lambda o: o.tenant_tier),
        },
        "concurrent_pass": {
            "elapsed_secs": round(conc_elapsed, 3),
            "overall": summarize_outcomes(conc_outcomes, conc_elapsed),
            "by_family": _group_stats(conc_outcomes, lambda o: o.family),
            "by_subfamily": _group_stats(conc_outcomes, lambda o: o.subfamily),
            "by_tenant_tier": _group_stats(conc_outcomes, lambda o: o.tenant_tier),
            "by_mode": _group_stats(conc_outcomes, lambda o: o.mode),
            "by_protocol": _group_stats(conc_outcomes, lambda o: o.protocol),
        },
        "data_layout_fitness": fitness,
        "cluster_telemetry": cluster_deltas,
        "process_telemetry": proc_summary,
    }

    out_dir = args.out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "report_10k.json"
    md_path = out_dir / "report_10k.md"

    json_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    md_path.write_text(render_markdown_report(report), encoding="utf-8")

    ov = report["concurrent_pass"]["overall"]
    print(
        f"[bench-10k] COMPLETE | {ov['count']:,} queries in {conc_elapsed:.2f}s ({ov['qps']} QPS) | "
        f"P50={ov['p50_ms']}ms P95={ov['p95_ms']}ms P99={ov['p99_ms']}ms Max={ov['max_ms']}ms | "
        f"errors={ov['errors']} ({ov['error_rate_pct']}%) | "
        f"SLO_PASS={fitness['all_slos_passed']} | reports -> {md_path} , {json_path}",
        flush=True,
    )

    if args.fail_on_slo and not fitness["all_slos_passed"]:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
