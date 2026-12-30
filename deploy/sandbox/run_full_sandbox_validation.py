#!/usr/bin/env python3
"""
TrajectDB Automated Live Isolated Local Sandbox Validation Harness.

Spins up 100% isolated temporary sandboxes using `./target/release/trajectdb`
(never touching production data or clusters), runs all 7 production readiness
gates live, writes structured JSON + Markdown reports, cleans up every child
process group and temporary directory on exit or SIGINT/SIGTERM, and exits 0
ONLY if EVERY gate passes. The servers do not inherit TrajectDB settings or cloud
credentials from the calling shell:

  Gate A — Real ClickHouse Migrations (002..028) + CLI Ops
  Gate B — Live Python `clickhouse-driver` Native TCP :9000 + Schema Evolution
           (uncompressed + LZ4 across spans, traces, trace_sessions,
            spans_per_session, trajectory_items, trace_dict, plus ALTER TABLE)
  Gate C — 3-Replica Multi-Raft + Coordinator (HTTP & TCP :9000) + SIGKILL Failover
  Gate D — 2-Pod Stateless S3 Mode (`--stateless-s3 --stateless-s3-durability sync`)
  Gate E — Unified Atomic BLAKE3 `backup` -> `verify-backup` -> `restore`
  Gate F — Sustained 60-Second Concurrent Stress, Maintenance & RSS Stability Soak
  Gate G — Real FutureAGI Production Query Builders Live Verification over Native TCP `:9000`
           (spans, traces, sessions, users, dashboards, evals, voice calls,
            agent graphs, property catalog, and trajectory hydration)

Usage:
  uv run --with "clickhouse-driver[lz4]" python3 deploy/sandbox/run_full_sandbox_validation.py \\
    --bin ./target/release/trajectdb \\
    --report /tmp/trajectdb-sandbox-report
"""

from __future__ import annotations

import argparse
import atexit
import concurrent.futures
import itertools
import json
import math
import os
import secrets
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple


DEFAULT_MIGRATIONS_ENV_VAR = "TRAJECTDB_SANDBOX_MIGRATIONS_DIR"
VALID_GATES: Tuple[str, ...] = ("A", "B", "C", "D", "E", "F", "G")
GATE_F_HTTP_WRITE_TIMEOUT_SECS: float = 15.0
GATE_F_TCP_CONNECT_TIMEOUT_SECS: float = 10.0
GATE_F_TCP_OP_TIMEOUT_SECS: float = 20.0
GATE_F_SQL_READ_TIMEOUT_SECS: float = 15.0
GATE_F_MAINT_OP_TIMEOUT_SECS: float = 30.0
GATE_F_RSS_SAMPLE_TIMEOUT_SECS: float = 2.0
GATE_F_RSS_SAMPLE_INTERVAL_SECS: float = 2.0
# With --cluster-url, reader pods may answer from a state that is several seconds old.
GATE_F_CLUSTER_VISIBILITY_SECS: float = 30.0
GATE_F_PRIMARY_READ_HEADERS: Dict[str, str] = {"X-TrajectDB-Read-Preference": "primary"}
GATE_F_NEEDLES: int = 5
GATE_F_MAX_WORKER_OP_TIMEOUT_SECS: float = max(
    GATE_F_HTTP_WRITE_TIMEOUT_SECS,
    GATE_F_TCP_CONNECT_TIMEOUT_SECS + GATE_F_TCP_OP_TIMEOUT_SECS,
    GATE_F_SQL_READ_TIMEOUT_SECS,
    GATE_F_MAINT_OP_TIMEOUT_SECS,
    GATE_F_RSS_SAMPLE_TIMEOUT_SECS,
)
GATE_F_WORKER_JOIN_TIMEOUT_SECS: float = max(35.0, GATE_F_MAX_WORKER_OP_TIMEOUT_SECS + 5.0)
_PROMETHEUS_RSS_BYTES_METRICS: Tuple[str, ...] = (
    "process_resident_memory_bytes",
    "trajectdb_process_resident_memory_bytes",
    "trajectdb_memory_rss_bytes",
    "container_memory_rss",
)
_PROMETHEUS_RSS_MB_METRICS: Tuple[str, ...] = (
    "trajectdb_memory_rss_mb",
    "trajectdb_rss_mb",
    "trajectdb_chaos_soak_cluster_rss_mb",
)

# Embedded fallback migration suite used when `--migrations-dir` and
# `TRAJECTDB_SANDBOX_MIGRATIONS_DIR` are not provided (e.g., in CI or a fresh container).
BUILTIN_SAMPLE_MIGRATIONS: Dict[str, str] = {
    "002_spans_v2.sql": """
CREATE TABLE IF NOT EXISTS spans (
    trace_id String,
    span_id String,
    project_id UUID,
    trace_session_id Nullable(UUID),
    name String,
    status LowCardinality(String) DEFAULT 'OK',
    start_time DateTime64(6, 'UTC'),
    end_time Nullable(DateTime64(6, 'UTC')),
    latency_ms Int32 DEFAULT 0,
    prompt_tokens Int32 DEFAULT 0,
    completion_tokens Int32 DEFAULT 0,
    total_tokens Int32 DEFAULT 0,
    cost Float64 DEFAULT 0.0,
    is_deleted UInt8 DEFAULT 0,
    _version UInt64 DEFAULT 1
) ENGINE = ReplacingMergeTree(_version, is_deleted)
ORDER BY (project_id, trace_id, span_id);
""",
    "008_per_session_rollup.sql": """
CREATE TABLE IF NOT EXISTS spans_per_session (
    project_id UUID,
    trace_session_id UUID,
    hour_first_seen DateTime('UTC'),
    span_count AggregateFunction(count),
    total_tokens_sum AggregateFunction(sum, Int64),
    cost_sum AggregateFunction(sum, Float64)
) ENGINE = AggregatingMergeTree
ORDER BY (project_id, trace_session_id, hour_first_seen);

CREATE MATERIALIZED VIEW IF NOT EXISTS spans_per_session_mv
TO spans_per_session AS
SELECT
    project_id,
    trace_session_id,
    toStartOfHour(min(start_time)) AS hour_first_seen,
    countState() AS span_count,
    sumState(toInt64(total_tokens)) AS total_tokens_sum,
    sumState(cost) AS cost_sum
FROM spans
WHERE is_deleted = 0 AND trace_session_id IS NOT NULL
GROUP BY project_id, trace_session_id;
""",
    "015_traces_and_trace_dict.sql": """
CREATE TABLE IF NOT EXISTS traces (
    id UUID,
    project_id UUID,
    name Nullable(String),
    session_id Nullable(UUID),
    external_id Nullable(String),
    tags String DEFAULT '[]',
    metadata String DEFAULT '{}',
    input String DEFAULT '',
    output String DEFAULT '',
    error String DEFAULT '',
    error_analysis_status LowCardinality(String) DEFAULT 'PENDING',
    created_at DateTime64(6, 'UTC'),
    updated_at DateTime64(6, 'UTC') DEFAULT now64(6, 'UTC'),
    is_deleted UInt8 DEFAULT 0,
    _version UInt64 DEFAULT 1
) ENGINE = ReplacingMergeTree(_version, is_deleted)
ORDER BY (project_id, id);

CREATE OR REPLACE DICTIONARY trace_dict (
    id UUID,
    project_id UUID,
    name Nullable(String),
    session_id Nullable(UUID),
    external_id Nullable(String),
    tags String DEFAULT '[]',
    error_analysis_status String DEFAULT 'PENDING',
    is_deleted UInt8 DEFAULT 0
)
PRIMARY KEY id
SOURCE(CLICKHOUSE(TABLE 'traces'))
LIFETIME(MIN 30 MAX 60)
LAYOUT(COMPLEX_KEY_HASHED());
""",
    "018_trace_sessions.sql": """
CREATE TABLE IF NOT EXISTS trace_sessions (
    project_id UUID,
    trace_session_id UUID,
    external_session_id String DEFAULT '',
    first_seen DateTime64(6, 'UTC'),
    version DateTime64(6, 'UTC') DEFAULT now64(6, 'UTC'),
    is_deleted UInt8 DEFAULT 0
) ENGINE = ReplacingMergeTree(version)
ORDER BY (project_id, trace_session_id);
""",
    "028_trajectory_items.sql": """
CREATE TABLE IF NOT EXISTS trajectory_items (
    project_id UUID,
    scope_id String,
    item_hash FixedString(32),
    item_type LowCardinality(String) DEFAULT 'raw',
    role LowCardinality(String) DEFAULT '',
    content String CODEC(ZSTD(3)),
    first_seen_at DateTime64(6, 'UTC') DEFAULT now64(6, 'UTC')
) ENGINE = ReplacingMergeTree(first_seen_at)
PRIMARY KEY (project_id, scope_id, item_hash)
ORDER BY (project_id, scope_id, item_hash);

ALTER TABLE spans
    ADD COLUMN IF NOT EXISTS input_item_hashes Array(String) DEFAULT [],
    ADD COLUMN IF NOT EXISTS output_item_hashes Array(String) DEFAULT [],
    ADD COLUMN IF NOT EXISTS tool_def_hashes Array(String) DEFAULT [],
    ADD COLUMN IF NOT EXISTS item_scope_id String DEFAULT '',
    ADD COLUMN IF NOT EXISTS payload_encoding LowCardinality(String) DEFAULT 'inline',
    ADD COLUMN IF NOT EXISTS payload_envelope String DEFAULT '';
""",
}


# ── Process & Sandbox Lifecycle Manager ───────────────────────────────────────


# What a server started here inherits from the calling shell: the needs of the operating system, the
# loader and the language runtime. Nothing else is passed on, because `trajectdb` also reads its
# settings, object-store addresses and cloud credentials from its environment, and a shell that is set
# up for a deployment must not connect a throwaway server to it.
INHERITED_ENV_NAMES = frozenset(
    ("PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "TMP", "TEMP", "LANG", "TZ")
    + ("SYSTEMROOT", "WINDIR", "USERPROFILE", "LLVM_PROFILE_FILE")
)
INHERITED_ENV_PREFIXES = ("LC_", "LD_", "DYLD_", "MALLOC_", "GLIBC_", "RUST_", "ASAN_", "LSAN_", "TSAN_", "UBSAN_")


def clean_child_env(extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """Return the environment of a child server: the inherited basics plus `extra`."""
    env = {
        key: value
        for key, value in os.environ.items()
        if key.upper() in INHERITED_ENV_NAMES or key.upper().startswith(INHERITED_ENV_PREFIXES)
    }
    env.update(extra or {})
    return env


class SandboxManager:
    """Tracks every spawned subprocess and temp directory so nothing ever leaks."""

    def __init__(self, keep_temp: bool = False) -> None:
        self.keep_temp = keep_temp
        self.root_dir = Path(tempfile.mkdtemp(prefix="trajectdb-sandbox-"))
        self._procs: List[Tuple[str, subprocess.Popen[bytes]]] = []
        self._lock = threading.Lock()
        self._cleaned = False

    def subdir(self, name: str) -> Path:
        p = self.root_dir / name
        p.mkdir(parents=True, exist_ok=True)
        return p

    def spawn(
        self,
        label: str,
        cmd: List[str],
        env: Optional[Dict[str, str]] = None,
    ) -> Tuple[subprocess.Popen[bytes], Path]:
        log_dir = self.subdir("logs")
        log_path = log_dir / f"{label}.log"
        with open(log_path, "wb") as log_fh:
            proc = subprocess.Popen(
                cmd,
                stdout=log_fh,
                stderr=subprocess.STDOUT,
                env=clean_child_env(env),
                start_new_session=(os.name == "posix"),
            )
        with self._lock:
            self._procs.append((label, proc))
        return proc, log_path

    @staticmethod
    def _signal_process_group(proc: subprocess.Popen[bytes], sig: int) -> None:
        if proc.poll() is not None:
            return
        if os.name == "posix":
            try:
                pgid = os.getpgid(proc.pid)
                if pgid == proc.pid:
                    os.killpg(pgid, sig)
                    return
            except (ProcessLookupError, PermissionError, OSError):
                pass
        try:
            proc.send_signal(sig)
        except Exception:
            pass

    def stop_proc(self, proc: subprocess.Popen[bytes], hard: bool = False) -> None:
        with self._lock:
            self._procs = [(lbl, p) for (lbl, p) in self._procs if p is not proc]
        if proc.poll() is not None:
            return
        try:
            if hard:
                self._signal_process_group(proc, signal.SIGKILL if os.name == "posix" else signal.SIGTERM)
                proc.kill()
            else:
                self._signal_process_group(proc, signal.SIGTERM)
            proc.wait(timeout=5)
        except Exception:
            try:
                self._signal_process_group(proc, signal.SIGKILL if os.name == "posix" else signal.SIGTERM)
                proc.kill()
                proc.wait(timeout=3)
            except Exception:
                pass

    def stop_all_procs(self, from_signal: bool = False) -> None:
        if from_signal:
            # Signal-safe snapshot without blocking on self._lock
            procs = list(self._procs)
            self._procs.clear()
        else:
            with self._lock:
                procs = list(self._procs)
                self._procs.clear()
        for _, proc in reversed(procs):
            if proc.poll() is None:
                self._signal_process_group(proc, signal.SIGTERM)
        deadline = time.monotonic() + (2.0 if from_signal else 5.0)
        for _, proc in reversed(procs):
            if proc.poll() is not None:
                continue
            rem = max(0.1, deadline - time.monotonic())
            try:
                proc.wait(timeout=rem)
            except Exception:
                try:
                    self._signal_process_group(proc, signal.SIGKILL if os.name == "posix" else signal.SIGTERM)
                    proc.kill()
                    proc.wait(timeout=2)
                except Exception:
                    pass

    def cleanup(self, from_signal: bool = False) -> None:
        if self._cleaned:
            return
        self._cleaned = True
        self.stop_all_procs(from_signal=from_signal)
        if not self.keep_temp and self.root_dir.exists():
            shutil.rmtree(self.root_dir, ignore_errors=True)


# ── Utility Helpers ───────────────────────────────────────────────────────────


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def pick_free_ports(count: int) -> List[int]:
    socks: List[socket.socket] = []
    ports: List[int] = []
    try:
        for _ in range(count):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.bind(("127.0.0.1", 0))
            ports.append(int(s.getsockname()[1]))
            socks.append(s)
    finally:
        for s in socks:
            s.close()
    return ports


def run_cli(
    bin_path: Path,
    args: List[str],
    timeout: float = 120.0,
    env: Optional[Dict[str, str]] = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(bin_path), *args],
        capture_output=True,
        text=True,
        timeout=timeout,
        env=clean_child_env(env),
    )


def http_json(
    base_url: str,
    method: str,
    path: str,
    payload: Optional[Any] = None,
    api_key: Optional[str] = None,
    timeout: float = 30.0,
    extra_headers: Optional[Dict[str, str]] = None,
) -> Tuple[int, Any, str]:
    url = f"{base_url.rstrip('/')}{path}"
    data = None
    headers: Dict[str, str] = dict(extra_headers or {})
    if payload is not None:
        if isinstance(payload, (bytes, bytearray)):
            data = bytes(payload)
        elif isinstance(payload, str):
            data = payload.encode("utf-8")
        else:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
        headers["X-API-Key"] = api_key
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw) if raw.strip() else None
            except Exception:
                parsed = raw
            return resp.status, parsed, raw
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw) if raw.strip() else None
        except Exception:
            parsed = raw
        return e.code, parsed, raw


def sql_query(
    base_url: str,
    sql: str,
    api_key: Optional[str] = None,
    timeout: float = 30.0,
    extra_headers: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    status, parsed, raw = http_json(
        base_url,
        "POST",
        "/api/v1/query",
        {"query": sql},
        api_key=api_key,
        timeout=timeout,
        extra_headers=extra_headers,
    )
    if status != 200:
        safe_raw = raw[:600].replace(api_key, "[REDACTED]") if api_key else raw[:600]
        raise RuntimeError(f"SQL query failed (HTTP {status}) for `{sql}`: {safe_raw}")
    if not isinstance(parsed, dict):
        safe_raw = raw[:400].replace(api_key, "[REDACTED]") if api_key else raw[:400]
        raise RuntimeError(f"Unexpected non-object SQL response for `{sql}`: {safe_raw}")
    return parsed


def extract_rows(res: Dict[str, Any]) -> List[Any]:
    rows = res.get("rows")
    if isinstance(rows, list):
        return rows
    data = res.get("data")
    if isinstance(data, list):
        return data
    return []


def row_value(row: Any, columns: List[str], col_name: str, default_idx: int = 0) -> Any:
    if isinstance(row, dict):
        if col_name in row:
            return row[col_name]
        for k, v in row.items():
            if k.lower() == col_name.lower():
                return v
        return next(iter(row.values()), None)
    if isinstance(row, (list, tuple)):
        if columns:
            for idx, c in enumerate(columns):
                if c.lower() == col_name.lower() and idx < len(row):
                    return row[idx]
        if default_idx < len(row):
            return row[default_idx]
    return row


def count_value(res: Dict[str, Any], column: str) -> int:
    """The number in `column` of the first row. Alias the count, because its default name varies."""
    rows = extract_rows(res)
    if not rows:
        raise RuntimeError(f"query returned no rows while reading {column}")
    columns = [str(c) for c in (res.get("columns") or [])]
    value = row_value(rows[0], columns, column, 0)
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise RuntimeError(f"query returned a non-integer {column}: {value!r}") from exc


def wait_for_health(
    base_url: str,
    timeout_secs: float = 20.0,
    proc: Optional[subprocess.Popen[bytes]] = None,
    log_path: Optional[Path] = None,
) -> None:
    deadline = time.monotonic() + timeout_secs
    last_err = ""
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            log_tail = ""
            if log_path and log_path.exists():
                log_tail = log_path.read_text(errors="replace")[-1200:]
            raise RuntimeError(
                f"Process exited prematurely with code {proc.returncode} while waiting for {base_url}.\nLog tail:\n{log_tail}"
            )
        for path in ("/health", "/healthz"):
            try:
                st, _, _ = http_json(base_url, "GET", path, timeout=1.5)
                if st == 200:
                    return
            except Exception as e:
                last_err = str(e)
        time.sleep(0.1)
    log_tail = ""
    if log_path and log_path.exists():
        log_tail = log_path.read_text(errors="replace")[-1200:]
    raise TimeoutError(f"Timed out waiting for {base_url} ({last_err}).\nLog tail:\n{log_tail}")


def wait_for_tcp_port(host: str, port: int, timeout_secs: float = 15.0) -> None:
    deadline = time.monotonic() + timeout_secs
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=1.0):
                return
        except OSError:
            time.sleep(0.1)
    raise TimeoutError(f"Timed out waiting for TCP {host}:{port}")


def query_raft_status(raft_addr: str, shard_id: int = 0) -> Optional[Dict[str, Any]]:
    """Query Multi-Raft HTTP status JSON on `GET /raft/group/{shard_id}/status`."""
    try:
        st, parsed, _ = http_json(
            f"http://{raft_addr}",
            "GET",
            f"/raft/group/{shard_id}/status",
            timeout=1.5,
        )
        if st == 200 and isinstance(parsed, dict):
            return parsed
    except Exception:
        return None
    return None


_PS_MISSING_LOGGED = False


def sample_rss_mb(pid: int) -> Optional[float]:
    global _PS_MISSING_LOGGED
    proc_status = Path(f"/proc/{pid}/status")
    try:
        if proc_status.is_file():
            for line in proc_status.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.startswith("VmRSS:"):
                    parts = line.split()
                    if len(parts) >= 2:
                        rss_kb = int(parts[1])
                        if rss_kb > 0:
                            return round(rss_kb / 1024.0, 2)
                    break
    except Exception:
        pass
    try:
        out = subprocess.check_output(
            ["ps", "-o", "rss=", "-p", str(pid)],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=GATE_F_RSS_SAMPLE_TIMEOUT_SECS,
        ).strip()
        if out:
            rss_kb = int(out)
            if rss_kb > 0:
                return round(rss_kb / 1024.0, 2)
    except FileNotFoundError:
        if not _PS_MISSING_LOGGED:
            _PS_MISSING_LOGGED = True
            print(
                f"[sandbox] WARNING: unable to sample RSS for pid {pid}: /proc/{pid}/status unavailable and `ps` not found",
                file=sys.stderr,
                flush=True,
            )
    except Exception:
        pass
    return None


def parse_prometheus_rss_mb(metrics_text: str) -> Optional[float]:
    """Extract process RSS in MiB from Prometheus exposition text (or JSON fallback).

    Returns None when no valid positive finite RSS gauge is present.
    """
    stripped = metrics_text.strip()
    if not stripped:
        return None
    if stripped.startswith("{"):
        try:
            obj = json.loads(stripped)
            if isinstance(obj, dict):
                for key in ("rss_mb", "memory_rss_mb", "resident_memory_mb"):
                    val = obj.get(key)
                    if (
                        isinstance(val, (int, float))
                        and not isinstance(val, bool)
                        and math.isfinite(val)
                        and val > 0
                    ):
                        return round(float(val), 2)
                for key in ("rss_bytes", "memory_rss_bytes", "process_resident_memory_bytes"):
                    val = obj.get(key)
                    if (
                        isinstance(val, (int, float))
                        and not isinstance(val, bool)
                        and math.isfinite(val)
                        and val > 0
                    ):
                        return round(float(val) / (1024.0 * 1024.0), 2)
        except Exception:
            return None
        return None

    for raw_line in stripped.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "{" in line:
            brace_open = line.index("{")
            brace_close = line.find("}", brace_open)
            if brace_close == -1:
                continue
            metric_name = line[:brace_open].strip()
            rest = line[brace_close + 1 :].strip().split()
        else:
            parts = line.split()
            if len(parts) < 2:
                continue
            metric_name = parts[0]
            rest = parts[1:]
        if not rest:
            continue
        try:
            value = float(rest[0])
        except ValueError:
            continue
        if not math.isfinite(value) or value <= 0:
            continue
        if metric_name in _PROMETHEUS_RSS_BYTES_METRICS:
            return round(value / (1024.0 * 1024.0), 2)
        if metric_name in _PROMETHEUS_RSS_MB_METRICS:
            return round(value, 2)
    return None


def probe_cluster_rss_mb(
    health_url: str,
    timeout: float = GATE_F_RSS_SAMPLE_TIMEOUT_SECS,
) -> Tuple[Optional[float], Optional[str]]:
    """Fetch `/metrics` unauthenticated from `--cluster-health-url` and parse process RSS in MiB.

    Never sends API keys or Authorization headers to the plaintext health listener.
    Returns `(rss_mb, None)` on success, `(None, "no_rss_gauge")` when `/metrics` responds
    HTTP 200 without any recognized RSS gauge, or `(None, "unreachable")` on transport/HTTP error.
    """
    base = health_url.rstrip("/")
    if not base:
        return None, "unreachable"
    if base.endswith("/metrics"):
        req_base, req_path = base[: -len("/metrics")], "/metrics"
    else:
        req_base, req_path = base, "/metrics"
    try:
        st, _, raw = http_json(req_base, "GET", req_path, api_key=None, timeout=timeout)
        if st != 200:
            return None, "unreachable"
        val = parse_prometheus_rss_mb(raw)
        if val is None:
            return None, "no_rss_gauge"
        return val, None
    except Exception:
        return None, "unreachable"


def sample_cluster_rss_mb(
    health_url: str,
    timeout: float = GATE_F_RSS_SAMPLE_TIMEOUT_SECS,
) -> Optional[float]:
    """Fetch Prometheus/health metrics unauthenticated from `--cluster-health-url`."""
    val, _ = probe_cluster_rss_mb(health_url, timeout=timeout)
    return val


def verify_check_table_result(
    table: str, chk: Dict[str, Any], context: str = ""
) -> int:
    """Verify a `CHECK TABLE` SQL JSON response has >=1 row and an explicit truthy `is_passed`."""
    prefix = f"{context} " if context else ""
    rows = extract_rows(chk)
    if not rows:
        raise RuntimeError(
            f"{prefix}CHECK TABLE {table} returned 0 rows (nothing verified)"
        )
    cols = chk.get("columns")
    col_list = [str(c) for c in cols] if isinstance(cols, list) else []
    has_is_passed_col = any(c.lower() == "is_passed" for c in col_list)
    for r in rows:
        if isinstance(r, dict):
            key = next((k for k in r.keys() if k.lower() == "is_passed"), None)
            if key is None:
                raise RuntimeError(
                    f"{prefix}CHECK TABLE {table} row missing `is_passed` column: {r}"
                )
            passed_val = r[key]
        else:
            if not has_is_passed_col:
                raise RuntimeError(
                    f"{prefix}CHECK TABLE {table} response missing `is_passed` column: columns={col_list!r}"
                )
            passed_val = row_value(r, col_list, "is_passed", 1)
        if passed_val not in (True, 1, "1", "true", "True"):
            raise RuntimeError(f"{prefix}CHECK TABLE {table} reported failure: {r}")
    return len(rows)


def percentile(values: List[float], pct: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    idx = min(len(s) - 1, max(0, int(math.ceil((pct / 100.0) * len(s))) - 1))
    return round(s[idx], 3)


def make_span_dict(
    name: str,
    trace_id: Optional[str] = None,
    span_id: Optional[str] = None,
    model: str = "gpt-4o",
    user_id: str = "sandbox-user",
    session_id: Optional[str] = None,
    project_id: Optional[str] = None,
    output_text: str = "sandbox validation output",
    input_tokens: int = 120,
    output_tokens: int = 45,
    cost_usd: float = 0.0025,
    start_ns: Optional[int] = None,
    extra_attrs: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    now_ns = start_ns if start_ns is not None else time.time_ns()
    sp: Dict[str, Any] = {
        "trace_id": trace_id or str(uuid.uuid4()),
        "span_id": span_id or uuid.uuid4().hex[:16],
        "name": name,
        "kind": "llm",
        "model": model,
        "user_id": user_id,
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "cost_usd": cost_usd,
        "output_text": output_text,
        "start_ns": now_ns,
        "end_ns": now_ns + 50_000_000,
    }
    attrs: Dict[str, Any] = {}
    if project_id:
        attrs["project_id"] = project_id
    if session_id:
        sp["session_id"] = session_id
        attrs["trace_session_id"] = session_id
    if extra_attrs:
        attrs.update(extra_attrs)
    if attrs:
        sp["attributes"] = attrs
    return sp


def discover_sql_migrations(migrations_dir: Path) -> List[Path]:
    """Return sorted top-level `.sql` migration files matching `trajectdb migrate` discovery.

    Matches `src/storage/migrations.rs::discover_migrations`:
    - top-level regular files only (no recursion; directories are skipped)
    - case-insensitive `.sql` extension
    - non-empty stem not starting with `.` (skips dotfiles such as `.hidden.sql` and `.sql`)
    """
    sql_files: List[Path] = []
    for p in migrations_dir.iterdir():
        if not p.is_file():
            continue
        if p.suffix.lower() != ".sql":
            continue
        stem = p.stem
        if not stem or stem.startswith("."):
            continue
        sql_files.append(p)
    sql_files.sort()
    if not sql_files:
        raise RuntimeError(
            f"No .sql migration files found in migrations directory: {migrations_dir}"
        )
    return sql_files


def parse_selected_gates(gates_arg: Optional[str]) -> List[str]:
    """Parse and validate `--gates`, refusing empty or unknown selections."""
    if gates_arg is None:
        raise ValueError("--gates must select at least one gate from A..G")
    selected: List[str] = []
    seen = set()
    for raw in gates_arg.split(","):
        tok = raw.strip().upper()
        if not tok:
            continue
        if tok not in VALID_GATES:
            raise ValueError(
                f"Unknown gate '{tok}' in --gates={gates_arg!r} "
                f"(expected comma-separated subset of {','.join(VALID_GATES)})"
            )
        if tok not in seen:
            seen.add(tok)
            selected.append(tok)
    if not selected:
        raise ValueError(
            f"--gates={gates_arg!r} selected zero gates; "
            f"specify at least one gate from {','.join(VALID_GATES)}"
        )
    return selected


def evaluate_suite_passed(gate_results: List["GateResult"]) -> bool:
    """Return True only when at least one gate executed and every executed gate passed."""
    return bool(gate_results) and all(g.passed for g in gate_results)


def resolve_migrations_dir(sandbox: SandboxManager, requested: Optional[str]) -> Tuple[Path, bool]:
    if requested is not None:
        if not requested.strip():
            raise FileNotFoundError("--migrations-dir is empty; pass a path or leave the flag out")
        p = Path(requested).expanduser().resolve()
        if not p.is_dir():
            raise FileNotFoundError(f"--migrations-dir does not exist: {p}")
        return p, False
    env_dir = os.environ.get(DEFAULT_MIGRATIONS_ENV_VAR, "").strip()
    if env_dir:
        p = Path(env_dir).expanduser().resolve()
        if not p.is_dir():
            raise FileNotFoundError(f"{DEFAULT_MIGRATIONS_ENV_VAR} does not exist: {p}")
        return p, False
    builtin_dir = sandbox.subdir("builtin_migrations")
    for fname, sql in sorted(BUILTIN_SAMPLE_MIGRATIONS.items()):
        (builtin_dir / fname).write_text(sql.strip() + "\n", encoding="utf-8")
    return builtin_dir, True


def check_clickhouse_driver_available() -> Tuple[bool, bool]:
    """Return (has_driver, has_lz4) in the current Python interpreter."""
    try:
        import clickhouse_driver  # type: ignore  # noqa: F401

        has_lz4 = False
        try:
            import lz4.block  # type: ignore  # noqa: F401
            import clickhouse_cityhash  # type: ignore  # noqa: F401

            has_lz4 = True
        except Exception:
            has_lz4 = False
        return True, has_lz4
    except Exception:
        return False, False


# ── Gate Result Model ─────────────────────────────────────────────────────────


@dataclass
class GateResult:
    gate: str
    title: str
    passed: bool
    duration_secs: float
    metrics: Dict[str, Any] = field(default_factory=dict)
    details: List[str] = field(default_factory=list)
    error: Optional[str] = None


# ── Gate A: All 28 Real ClickHouse Migrations + CLI Ops ───────────────────────


def run_gate_a(
    sandbox: SandboxManager,
    bin_path: Path,
    migrations_dir: Path,
    used_builtin: bool,
) -> GateResult:
    t0 = time.monotonic()
    details: List[str] = []
    metrics: Dict[str, Any] = {}
    proc: Optional[subprocess.Popen[bytes]] = None
    try:
        metrics["migrations_dir"] = str(migrations_dir)
        metrics["used_builtin_fallback"] = used_builtin
        metrics["migration_files_discovered"] = 0
        sql_files = discover_sql_migrations(migrations_dir)
        expected_migrations = len(sql_files)
        metrics["migration_files_discovered"] = expected_migrations

        http_port, tcp_port = pick_free_ports(2)
        data_dir = sandbox.subdir("gate_a_data")
        base_url = f"http://127.0.0.1:{http_port}"

        proc, log_path = sandbox.spawn(
            "gate_a_server",
            [
                str(bin_path),
                "serve",
                "--data",
                str(data_dir),
                "--node-id",
                "sandbox-gate-a",
                "--bind",
                f"127.0.0.1:{http_port}",
                "--clickhouse-tcp-port",
                str(tcp_port),
                "--workers",
                "4",
                "--drain-secs",
                "0",
                "--scrub-interval-secs",
                "0",
            ],
        )
        wait_for_health(base_url, timeout_secs=20.0, proc=proc, log_path=log_path)

        # 1. migrate plan
        plan_res = run_cli(
            bin_path, ["migrate", "plan", "--dir", str(migrations_dir), "--url", base_url]
        )
        if plan_res.returncode != 0:
            raise RuntimeError(
                f"migrate plan failed (rc={plan_res.returncode}): {plan_res.stderr or plan_res.stdout}"
            )
        details.append(f"migrate plan succeeded ({expected_migrations} migration files)")

        # 2. migrate up
        up_t0 = time.monotonic()
        up_res = run_cli(
            bin_path, ["migrate", "up", "--dir", str(migrations_dir), "--url", base_url]
        )
        up_ms = round((time.monotonic() - up_t0) * 1000.0, 2)
        if up_res.returncode != 0:
            raise RuntimeError(
                f"migrate up failed (rc={up_res.returncode}):\nSTDOUT:\n{up_res.stdout}\nSTDERR:\n{up_res.stderr}"
            )
        metrics["migrate_up_ms"] = up_ms
        details.append(f"migrate up applied {expected_migrations} migrations in {up_ms} ms")

        # 3. idempotent re-run
        up2_res = run_cli(
            bin_path, ["migrate", "up", "--dir", str(migrations_dir), "--url", base_url]
        )
        if up2_res.returncode != 0:
            raise RuntimeError(
                f"idempotent migrate up failed (rc={up2_res.returncode}): {up2_res.stderr or up2_res.stdout}"
            )
        details.append("idempotent migrate up re-run exited 0")

        # 4. migrate status
        st_res = run_cli(
            bin_path, ["migrate", "status", "--dir", str(migrations_dir), "--url", base_url]
        )
        if st_res.returncode != 0:
            raise RuntimeError(
                f"migrate status failed (rc={st_res.returncode}): {st_res.stderr or st_res.stdout}"
            )
        details.append("migrate status exited 0")

        # 5. migrate validate (clean)
        val_res = run_cli(
            bin_path, ["migrate", "validate", "--dir", str(migrations_dir), "--url", base_url]
        )
        if val_res.returncode != 0:
            raise RuntimeError(
                f"migrate validate failed (rc={val_res.returncode}): {val_res.stderr or val_res.stdout}"
            )
        details.append("migrate validate exited 0 (all BLAKE3 checksums match)")

        # 6. Drift detection check (mutated copy MUST fail non-zero!)
        drift_dir = sandbox.subdir("gate_a_drifted_migrations")
        for f in sql_files:
            shutil.copy2(f, drift_dir / f.name)
        first_copy = drift_dir / sql_files[0].name
        first_copy.write_text(
            first_copy.read_text(encoding="utf-8") + "\n-- drift probe\n",
            encoding="utf-8",
        )
        drift_res = run_cli(
            bin_path, ["migrate", "validate", "--dir", str(drift_dir), "--url", base_url]
        )
        if drift_res.returncode == 0:
            raise RuntimeError("migrate validate unexpectedly succeeded on drifted migration file!")
        metrics["drift_detection_caught"] = True
        details.append("migrate validate caught checksum drift (non-zero exit)")

        # 7. trajectdb doctor
        doc_res = run_cli(bin_path, ["doctor", "--url", base_url])
        if doc_res.returncode != 0:
            raise RuntimeError(
                f"trajectdb doctor failed (rc={doc_res.returncode}): {doc_res.stderr or doc_res.stdout}"
            )
        details.append("trajectdb doctor exited 0")

        # 8. Verify system.tables, system.columns, system.migrations, SHOW CREATE TABLE, OPTIMIZE TABLE, CHECK TABLE
        sys_tables_res = sql_query(base_url, "SELECT name FROM system.tables ORDER BY name")
        sys_table_cols = sys_tables_res.get("columns", [])
        table_names = [
            str(row_value(r, sys_table_cols, "name", 0)) for r in extract_rows(sys_tables_res)
        ]
        metrics["system_tables_count"] = len(table_names)
        for required in ("spans", "traces", "trace_sessions", "spans_per_session", "trajectory_items"):
            if required not in table_names:
                raise RuntimeError(f"Expected table `{required}` in system.tables, got: {table_names}")

        sys_cols_res = sql_query(
            base_url,
            "SELECT table, name, type FROM system.columns WHERE table IN ('spans', 'traces', 'trajectory_items')",
        )
        sys_cols_count = len(extract_rows(sys_cols_res))
        metrics["system_columns_checked"] = sys_cols_count
        if sys_cols_count < 15:
            raise RuntimeError(f"Expected >= 15 columns in system.columns, got {sys_cols_count}")

        sys_migs_res = sql_query(
            base_url, "SELECT version, name, checksum FROM system.migrations ORDER BY version"
        )
        mig_rows = extract_rows(sys_migs_res)
        metrics["system_migrations_count"] = len(mig_rows)
        if len(mig_rows) != expected_migrations:
            raise RuntimeError(
                f"system.migrations count mismatch: expected {expected_migrations}, got {len(mig_rows)}"
            )

        show_create_traj = sql_query(base_url, "SHOW CREATE TABLE trajectory_items")
        if not extract_rows(show_create_traj) or "CREATE TABLE" not in json.dumps(show_create_traj).upper():
            raise RuntimeError(f"SHOW CREATE TABLE trajectory_items returned invalid DDL: {show_create_traj}")

        show_create_dict = sql_query(base_url, "SHOW CREATE DICTIONARY trace_dict")
        if not extract_rows(show_create_dict) or "CREATE DICTIONARY" not in json.dumps(show_create_dict).upper():
            raise RuntimeError(f"SHOW CREATE DICTIONARY trace_dict returned invalid DDL: {show_create_dict}")

        show_create_mv = sql_query(base_url, "SHOW CREATE VIEW spans_per_session_mv")
        if not extract_rows(show_create_mv) or "MATERIALIZED VIEW" not in json.dumps(show_create_mv).upper():
            raise RuntimeError(f"SHOW CREATE VIEW spans_per_session_mv returned invalid DDL: {show_create_mv}")

        # Seed rows into spans (which also projects built-in `traces`) & custom table `trajectory_items`
        # so OPTIMIZE TABLE / CHECK TABLE inspect real stored .tseg and .ctseg segments!
        proj_id = str(uuid.uuid4())
        tr_id = str(uuid.uuid4())
        st_ing, _, raw_ing = http_json(
            base_url,
            "POST",
            "/api/v1/spans/batch",
            [make_span_dict("gate_a_span", trace_id=tr_id, project_id=proj_id)],
        )
        if st_ing not in (200, 201, 202):
            raise RuntimeError(f"Gate A span ingest failed ({st_ing}): {raw_ing}")

        # Only the built-in summary has a `trace_id`. The `traces` table of the migrations has an `id`.
        traces_view = sql_query(base_url, "SELECT count(trace_id) FROM traces")
        if int(row_value(extract_rows(traces_view)[0], traces_view.get("columns", []), "count", 0)) < 1:
            raise RuntimeError(f"Built-in traces view returned 0 rows after span ingest: {traces_view}")

        sql_query(
            base_url,
            f"INSERT INTO trajectory_items (project_id, scope_id, item_hash, item_type, role, content) "
            f"VALUES ('{proj_id}', '__project__', '0123456789abcdef0123456789abcdef', 'system_prompt', 'system', 'gate-a system prompt')",
        )

        sql_query(base_url, "OPTIMIZE TABLE spans FINAL")
        sql_query(base_url, "OPTIMIZE TABLE trajectory_items FINAL")

        chk_spans = sql_query(base_url, "CHECK TABLE spans")
        chk_traj = sql_query(base_url, "CHECK TABLE trajectory_items")
        metrics["check_table_spans_parts"] = verify_check_table_result(
            "spans", chk_spans, context="Gate A"
        )
        metrics["check_table_trajectory_items_parts"] = verify_check_table_result(
            "trajectory_items", chk_traj, context="Gate A"
        )

        details.append(
            f"Verified system.tables ({len(table_names)}), system.columns ({sys_cols_count}), "
            f"system.migrations ({len(mig_rows)}), SHOW CREATE TABLE/VIEW/DICTIONARY, OPTIMIZE TABLE, CHECK TABLE"
        )
        return GateResult(
            gate="A",
            title=f"ClickHouse Migrations ({expected_migrations} SQL files) + CLI Ops",
            passed=True,
            duration_secs=round(time.monotonic() - t0, 3),
            metrics=metrics,
            details=details,
        )
    except Exception as e:
        return GateResult(
            gate="A",
            title="ClickHouse Migrations + CLI Ops",
            passed=False,
            duration_secs=round(time.monotonic() - t0, 3),
            metrics=metrics,
            details=details,
            error=str(e),
        )
    finally:
        if proc is not None:
            sandbox.stop_proc(proc)


# ── Gate B: Live Python clickhouse-driver Native TCP :9000 + Schema Evolution ─


GATE_B_DRIVER_SCRIPT = r"""
import json, sys, uuid
from datetime import datetime, timezone
from clickhouse_driver import Client

host = sys.argv[1]
port = int(sys.argv[2])
project_id = sys.argv[3]
trace_id = sys.argv[4]
session_id = sys.argv[5]
run_lz4 = sys.argv[6] == "1"

results = {
    "uncompressed": {},
    "lz4": {},
}

modes = [("uncompressed", False)]
if run_lz4:
    modes.append(("lz4", "lz4"))

for mode_name, comp in modes:
    c = Client(host=host, port=port, compression=comp, connect_timeout=10, send_receive_timeout=30)
    ping_rows = c.execute("SELECT 1")
    assert ping_rows and int(ping_rows[0][0]) == 1, f"{mode_name} SELECT 1 failed: {ping_rows}"

    # 1. Query `spans` over Native TCP
    sp_rows = c.execute("SELECT name, model, input_tokens FROM spans ORDER BY name ASC")
    assert len(sp_rows) >= 2, f"{mode_name} expected >=2 spans, got {sp_rows}"

    # 2. Query built-in `traces` summary view over Native TCP (populated from ingested spans)
    tr_rows = c.execute("SELECT trace_id, span_count FROM traces ORDER BY trace_id ASC")
    assert len(tr_rows) >= 1, f"{mode_name} traces query mismatch: {tr_rows}"

    # 3. Insert & query `trace_sessions` over Native TCP (native UUID + DateTime64(6) wire types!)
    now_dt = datetime(2026, 1, 15, 12, 0, 0, tzinfo=timezone.utc)
    sess_uuid = str(uuid.uuid4()) if mode_name == "lz4" else session_id
    c.execute(
        "INSERT INTO trace_sessions (project_id, trace_session_id, external_session_id, first_seen, is_deleted) VALUES",
        [
            (project_id, sess_uuid, f"ext-sess-{mode_name}", now_dt, 0),
        ],
    )
    ts_rows = c.execute(f"SELECT external_session_id FROM trace_sessions WHERE trace_session_id = '{sess_uuid}'")
    assert len(ts_rows) == 1 and ts_rows[0][0] == f"ext-sess-{mode_name}", f"{mode_name} trace_sessions mismatch: {ts_rows}"

    # 4. Query `spans_per_session` MV / rollup table over Native TCP
    # count() returns a row for an empty table too, so read the rollup of the seeded spans.
    sps_rows = c.execute(
        f"SELECT countMerge(span_count) AS cnt FROM spans_per_session WHERE project_id = '{project_id}'"
    )
    assert sps_rows and int(sps_rows[0][0]) >= 1, f"{mode_name} spans_per_session is empty: {sps_rows}"

    # 5. Insert & query `trajectory_items` over Native TCP (FixedString(32) + LowCardinality(String)!)
    item_hash = (f"{mode_name:0<32}"[:32])
    c.execute(
        "INSERT INTO trajectory_items (project_id, scope_id, item_hash, item_type, role, content) VALUES",
        [
            (project_id, sess_uuid, item_hash, "message", "assistant", f"deduped trajectory payload ({mode_name})"),
        ],
    )
    ti_rows = c.execute(f"SELECT role, content FROM trajectory_items WHERE item_hash = '{item_hash}'")
    assert len(ti_rows) == 1 and ti_rows[0][0] == "assistant", f"{mode_name} trajectory_items mismatch: {ti_rows}"

    # 6. Query `trace_dict` & `trace_sessions_dict` (reloaded from traces & trace_sessions!)
    c.execute("SYSTEM RELOAD DICTIONARIES")
    dict_rows = c.execute(f"SELECT dictGetOrDefault('trace_dict', 'name', '{trace_id}', 'missing')")
    assert dict_rows and dict_rows[0][0] == "tcp-trace-dict-verified", f"{mode_name} trace_dict lookup mismatch: {dict_rows}"

    # 7. Live ALTER TABLE schema evolution on custom table over Native TCP
    evo_tbl = f"sandbox_tcp_evo_{mode_name}"
    c.execute(
        f"CREATE TABLE IF NOT EXISTS {evo_tbl} "
        f"(id Int64, label String, _version UInt64) "
        f"ENGINE = ReplacingMergeTree(_version) ORDER BY id"
    )
    c.execute(f"INSERT INTO {evo_tbl} (id, label, _version) VALUES", [(1, "alpha", 1), (2, "beta", 1)])
    c.execute(f"ALTER TABLE {evo_tbl} ADD COLUMN IF NOT EXISTS region String DEFAULT 'us-east'")
    r_add = c.execute(f"SELECT id, region FROM {evo_tbl} ORDER BY id ASC")
    assert r_add == [(1, "us-east"), (2, "us-east")], f"{mode_name} ADD COLUMN mismatch: {r_add}"

    c.execute(f"ALTER TABLE {evo_tbl} RENAME COLUMN region TO cloud_region")
    c.execute(f"ALTER TABLE {evo_tbl} MODIFY COLUMN cloud_region Nullable(String)")
    c.execute(f"ALTER TABLE {evo_tbl} UPDATE cloud_region = 'eu-central' WHERE id = 2")
    r_upd = c.execute(f"SELECT id, cloud_region FROM {evo_tbl} ORDER BY id ASC")
    assert r_upd[0][1] == "us-east" and r_upd[1][1] == "eu-central", f"{mode_name} RENAME/MODIFY/UPDATE mismatch: {r_upd}"

    c.execute(f"ALTER TABLE {evo_tbl} DROP COLUMN cloud_region")
    r_drop = c.execute(f"SELECT id, label FROM {evo_tbl} ORDER BY id ASC")
    assert len(r_drop) == 2, f"{mode_name} post-DROP query failed: {r_drop}"

    # 8. Live ALTER TABLE schema evolution on built-in `spans` over Native TCP
    ext_a = f"sandbox_ext_{mode_name}"
    ext_b = f"sandbox_ext_{mode_name}_v2"
    c.execute(f"ALTER TABLE spans ADD COLUMN IF NOT EXISTS {ext_a} String DEFAULT 'tier-standard'")
    r_sp_add = c.execute(f"SELECT name, {ext_a} FROM spans WHERE name = 'tcp_seed_span_1'")
    assert len(r_sp_add) >= 1 and r_sp_add[0][1] == "tier-standard", f"{mode_name} spans ADD COLUMN mismatch: {r_sp_add}"

    c.execute(f"ALTER TABLE spans RENAME COLUMN {ext_a} TO {ext_b}")
    c.execute(f"ALTER TABLE spans MODIFY COLUMN {ext_b} Nullable(String)")
    r_sp_ren = c.execute(f"SELECT name, {ext_b} FROM spans WHERE name = 'tcp_seed_span_1'")
    assert len(r_sp_ren) >= 1 and r_sp_ren[0][1] == "tier-standard", f"{mode_name} spans RENAME/MODIFY mismatch: {r_sp_ren}"

    c.execute(f"ALTER TABLE spans CLEAR COLUMN {ext_b}")
    c.execute(f"ALTER TABLE spans DROP COLUMN {ext_b}")

    c.disconnect()
    results[mode_name] = {
        "spans_queried": len(sp_rows),
        "traces_verified": len(tr_rows),
        "trace_sessions_verified": len(ts_rows),
        "spans_per_session_span_count": int(sps_rows[0][0]),
        "trajectory_items_verified": len(ti_rows),
        "trace_dict_value": dict_rows[0][0],
        "custom_table_alter_ops": 5,
        "spans_alter_ops": 5,
    }

print(json.dumps(results))
"""


def run_gate_b(
    sandbox: SandboxManager,
    bin_path: Path,
    migrations_dir: Path,
) -> GateResult:
    t0 = time.monotonic()
    details: List[str] = []
    metrics: Dict[str, Any] = {}
    proc: Optional[subprocess.Popen[bytes]] = None
    try:
        discover_sql_migrations(migrations_dir)
        http_port, tcp_port = pick_free_ports(2)
        data_dir = sandbox.subdir("gate_b_data")
        base_url = f"http://127.0.0.1:{http_port}"

        proc, log_path = sandbox.spawn(
            "gate_b_server",
            [
                str(bin_path),
                "serve",
                "--data",
                str(data_dir),
                "--node-id",
                "sandbox-gate-b",
                "--bind",
                f"127.0.0.1:{http_port}",
                "--clickhouse-tcp-port",
                str(tcp_port),
                "--workers",
                "4",
                "--drain-secs",
                "0",
                "--scrub-interval-secs",
                "0",
            ],
        )
        wait_for_health(base_url, timeout_secs=20.0, proc=proc, log_path=log_path)
        wait_for_tcp_port("127.0.0.1", tcp_port, timeout_secs=15.0)

        # Apply migrations first so traces, trace_sessions, spans_per_session, trajectory_items, trace_dict exist
        up_res = run_cli(
            bin_path, ["migrate", "up", "--dir", str(migrations_dir), "--url", base_url]
        )
        if up_res.returncode != 0:
            raise RuntimeError(f"Gate B migrate up failed: {up_res.stderr or up_res.stdout}")

        project_id = str(uuid.uuid4())
        trace_id = str(uuid.uuid4())
        session_id = str(uuid.uuid4())

        # Seed spans via HTTP batch (triggers spans_per_session_mv as well!)
        seed_spans = [
            make_span_dict(
                "tcp_seed_span_1",
                trace_id=trace_id,
                project_id=project_id,
                session_id=session_id,
                input_tokens=200,
                output_tokens=80,
                cost_usd=0.004,
            ),
            make_span_dict(
                "tcp_seed_span_2",
                trace_id=trace_id,
                project_id=project_id,
                session_id=session_id,
                input_tokens=150,
                output_tokens=60,
                cost_usd=0.003,
            ),
        ]
        st, _, raw = http_json(base_url, "POST", "/api/v1/spans/batch", seed_spans)
        if st not in (200, 201, 202):
            raise RuntimeError(f"Gate B seed span ingest failed ({st}): {raw}")

        # Seed the source table of trace_dict. The driver reloads all dictionaries before it reads this row.
        sql_query(
            base_url,
            f"INSERT INTO traces (id, project_id, name, session_id, created_at) "
            f"VALUES ('{trace_id}', '{project_id}', 'tcp-trace-dict-verified', '{session_id}', '2026-01-15 00:00:00')",
        )

        # Execute the clickhouse-driver test harness either in-process or via `uv run --with clickhouse-driver[lz4]`
        has_driver, has_lz4 = check_clickhouse_driver_available()
        driver_script_path = sandbox.subdir("scripts") / "gate_b_driver.py"
        driver_script_path.write_text(GATE_B_DRIVER_SCRIPT, encoding="utf-8")

        if has_driver and has_lz4:
            cmd = [
                sys.executable,
                str(driver_script_path),
                "127.0.0.1",
                str(tcp_port),
                project_id,
                trace_id,
                session_id,
                "1",
            ]
            metrics["driver_runner"] = "current_python"
        elif shutil.which("uv"):
            cmd = [
                "uv",
                "run",
                "--quiet",
                "--with",
                "clickhouse-driver[lz4]",
                "python3",
                str(driver_script_path),
                "127.0.0.1",
                str(tcp_port),
                project_id,
                trace_id,
                session_id,
                "1",
            ]
            metrics["driver_runner"] = "uv_with_clickhouse_driver_lz4"
        elif has_driver:
            cmd = [
                sys.executable,
                str(driver_script_path),
                "127.0.0.1",
                str(tcp_port),
                project_id,
                trace_id,
                session_id,
                "0",
            ]
            metrics["driver_runner"] = "current_python_no_lz4"
        else:
            raise RuntimeError(
                "Neither `clickhouse-driver` nor `uv` is available to run Gate B Native TCP driver verification"
            )

        res = subprocess.run(cmd, capture_output=True, text=True, timeout=120.0)
        if res.returncode != 0:
            raise RuntimeError(
                f"clickhouse-driver Native TCP suite failed (rc={res.returncode}):\n"
                f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
            )
        parsed = json.loads(res.stdout.strip().splitlines()[-1])
        metrics["tcp_results"] = parsed
        lz4_tested = bool(parsed.get("lz4"))
        metrics["lz4_tested"] = lz4_tested
        mode_desc = "uncompressed + LZ4" if lz4_tested else "uncompressed only (lz4 unavailable)"
        title_suffix = "(Uncompressed + LZ4)" if lz4_tested else "(Uncompressed only — LZ4 unavailable)"
        details.append(
            f"clickhouse-driver Native TCP :9000 passed {mode_desc} across "
            "spans, traces, trace_sessions, spans_per_session, trajectory_items, trace_dict"
        )
        details.append(
            "Online ALTER TABLE (ADD/RENAME/MODIFY/UPDATE/DROP COLUMN) verified on custom tables and built-in spans over Native TCP"
        )
        return GateResult(
            gate="B",
            title=f"Live Python clickhouse-driver Native TCP (:9000) + Schema Evolution {title_suffix}",
            passed=True,
            duration_secs=round(time.monotonic() - t0, 3),
            metrics=metrics,
            details=details,
        )
    except Exception as e:
        return GateResult(
            gate="B",
            title="Live Python clickhouse-driver Native TCP (:9000) + Schema Evolution",
            passed=False,
            duration_secs=round(time.monotonic() - t0, 3),
            metrics=metrics,
            details=details,
            error=str(e),
        )
    finally:
        if proc is not None:
            sandbox.stop_proc(proc)


# ── Gate C: 3-Node Multi-Raft + Coordinator (HTTP & TCP :9000) + SIGKILL ──────


def run_gate_c(
    sandbox: SandboxManager, bin_path: Path, *, skip_native_tcp: bool = False
) -> GateResult:
    t0 = time.monotonic()
    details: List[str] = []
    metrics: Dict[str, Any] = {}
    node_procs: List[Optional[subprocess.Popen[bytes]]] = [None, None, None]
    coord_proc: Optional[subprocess.Popen[bytes]] = None
    try:
        ports = pick_free_ports(8)
        http_ports = ports[0:3]
        raft_ports = ports[3:6]
        coord_http_port = ports[6]
        coord_tcp_port = ports[7]

        http_addrs = [f"127.0.0.1:{p}" for p in http_ports]
        raft_addrs = [f"127.0.0.1:{p}" for p in raft_ports]
        coord_http_url = f"http://127.0.0.1:{coord_http_port}"
        peers_spec = ",".join(f"{i + 1}={raft_addrs[i]}" for i in range(3))
        mr_shards_spec = "0=" + "+".join(
            f"{i + 1}@http://{http_addrs[i]}|{raft_addrs[i]}" for i in range(3)
        )

        node_dirs = [sandbox.subdir(f"gate_c_node_{i + 1}") for i in range(3)]
        node_logs: List[Path] = []

        def spawn_replica(idx: int) -> Tuple[subprocess.Popen[bytes], Path]:
            nid = idx + 1
            return sandbox.spawn(
                f"gate_c_node_{nid}",
                [
                    str(bin_path),
                    "serve",
                    "--data",
                    str(node_dirs[idx]),
                    "--node-id",
                    f"sandbox-mr-node-{nid}",
                    "--bind",
                    http_addrs[idx],
                    "--workers",
                    "4",
                    "--drain-secs",
                    "0",
                    "--scrub-interval-secs",
                    "0",
                    "--wal-fsync-every",
                    "1",
                    "--multi-raft-shard-id",
                    "0",
                    "--multi-raft-node-id",
                    str(nid),
                    "--multi-raft-bind",
                    raft_addrs[idx],
                    "--multi-raft-peers",
                    peers_spec,
                    "--multi-raft-heartbeat-ms",
                    "30",
                    "--multi-raft-election-timeout-ms",
                    "180",
                ],
            )

        for i in range(3):
            p, lp = spawn_replica(i)
            node_procs[i] = p
            node_logs.append(lp)

        coord_proc, coord_log = sandbox.spawn(
            "gate_c_coordinator",
            [
                str(bin_path),
                "coordinator",
                "--bind",
                f"127.0.0.1:{coord_http_port}",
                "--clickhouse-tcp-port",
                str(coord_tcp_port),
                "--workers",
                "8",
                "--drain-secs",
                "0",
                "--multi-raft-shards",
                mr_shards_spec,
            ],
        )

        for i in range(3):
            wait_for_health(f"http://{http_addrs[i]}", timeout_secs=20.0, proc=node_procs[i], log_path=node_logs[i])
        wait_for_health(coord_http_url, timeout_secs=20.0, proc=coord_proc, log_path=coord_log)
        wait_for_tcp_port("127.0.0.1", coord_tcp_port, timeout_secs=15.0)

        # Wait for initial Multi-Raft leader election
        leader1_idx: Optional[int] = None
        term1 = 0
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline and leader1_idx is None:
            for idx, raddr in enumerate(raft_addrs):
                st = query_raft_status(raddr, 0)
                if st and st.get("role") == "LEADER" and int(st.get("commit_index", 0)) >= 1:
                    leader1_idx = idx
                    term1 = int(st.get("current_term", 0))
                    break
            if leader1_idx is None:
                time.sleep(0.1)
        if leader1_idx is None:
            raise RuntimeError("Multi-Raft group failed to elect initial leader within 15s")
        metrics["initial_leader_node_id"] = leader1_idx + 1
        metrics["initial_term"] = term1
        details.append(f"3-node Multi-Raft elected leader node-{leader1_idx + 1} (term {term1})")

        # Broadcast DDL through Coordinator (custom table + ALTER TABLE + built-in spans extension)
        sql_query(
            coord_http_url,
            "CREATE TABLE mr_sandbox_evo (id Int64, label String, _version UInt64) "
            "ENGINE = ReplacingMergeTree(_version) ORDER BY id",
        )
        sql_query(
            coord_http_url,
            "ALTER TABLE mr_sandbox_evo ADD COLUMN region String DEFAULT 'us-east'",
        )
        sql_query(
            coord_http_url,
            "ALTER TABLE spans ADD COLUMN IF NOT EXISTS mr_deploy_ring String DEFAULT 'canary'",
        )

        # Write pre-kill batch of 30 spans through Coordinator HTTP
        pre_kill_spans = [
            make_span_dict(f"mr_pre_kill_{i}", output_text=f"multiraft committed pre-kill span #{i}")
            for i in range(30)
        ]
        st_pre, _, raw_pre = http_json(coord_http_url, "POST", "/api/v1/spans/batch", pre_kill_spans)
        if st_pre not in (200, 201, 202):
            raise RuntimeError(f"Pre-kill Coordinator batch ingest failed ({st_pre}): {raw_pre}")

        # Verify Coordinator Native TCP :9000 responds before failover
        tcp_check_ok = False
        has_driver, _ = check_clickhouse_driver_available()
        if skip_native_tcp:
            pass
        elif has_driver:
            from clickhouse_driver import Client  # type: ignore

            c = Client(host="127.0.0.1", port=coord_tcp_port, connect_timeout=10, send_receive_timeout=20)
            tcp_cnt = c.execute("SELECT count() FROM spans")
            c.disconnect()
            assert tcp_cnt and int(tcp_cnt[0][0]) >= 30, f"Coordinator TCP count mismatch: {tcp_cnt}"
            tcp_check_ok = True
        elif shutil.which("uv"):
            probe = subprocess.run(
                [
                    "uv",
                    "run",
                    "--quiet",
                    "--with",
                    "clickhouse-driver",
                    "python3",
                    "-c",
                    f"from clickhouse_driver import Client; "
                    f"c = Client('127.0.0.1', port={coord_tcp_port}); "
                    f"r = c.execute('SELECT count() FROM spans'); "
                    f"c.disconnect(); assert int(r[0][0]) >= 30, r; print(r[0][0])",
                ],
                capture_output=True,
                text=True,
                timeout=60.0,
            )
            if probe.returncode != 0:
                raise RuntimeError(f"Coordinator TCP probe failed: {probe.stderr or probe.stdout}")
            tcp_check_ok = True
        if not tcp_check_ok:
            if not skip_native_tcp:
                raise RuntimeError(
                    "Gate C requires `clickhouse-driver` or `uv` to verify Coordinator Native TCP :9000 "
                    "(or pass --skip-native-tcp to explicitly skip Native TCP verification)"
                )
            details.append("Coordinator Native TCP :9000 query check skipped (--skip-native-tcp)")
        metrics["coordinator_tcp_verified"] = tcp_check_ok
        metrics["coordinator_tcp_skipped"] = not tcp_check_ok

        # SIGKILL the active Multi-Raft leader after acknowledging pre-kill batch!
        victim_proc = node_procs[leader1_idx]
        assert victim_proc is not None
        kill_t0 = time.monotonic()
        sandbox.stop_proc(victim_proc, hard=True)
        node_procs[leader1_idx] = None
        details.append(f"Injected SIGKILL on active leader node-{leader1_idx + 1}")

        # Wait for remaining 2 replicas to elect a new leader!
        leader2_idx: Optional[int] = None
        term2 = 0
        failover_deadline = time.monotonic() + 15.0
        while time.monotonic() < failover_deadline and leader2_idx is None:
            for idx, raddr in enumerate(raft_addrs):
                if idx == leader1_idx:
                    continue
                st = query_raft_status(raddr, 0)
                if (
                    st
                    and st.get("role") == "LEADER"
                    and int(st.get("current_term", 0)) > term1
                ):
                    leader2_idx = idx
                    term2 = int(st.get("current_term", 0))
                    break
            if leader2_idx is None:
                time.sleep(0.05)
        if leader2_idx is None:
            raise RuntimeError("Remaining 2 Multi-Raft nodes failed to elect new leader after SIGKILL")
        failover_ms = round((time.monotonic() - kill_t0) * 1000.0, 2)
        metrics["failover_leader_node_id"] = leader2_idx + 1
        metrics["failover_term"] = term2
        metrics["failover_ms"] = failover_ms
        details.append(
            f"New leader node-{leader2_idx + 1} elected (term {term2}) in {failover_ms} ms"
        )

        # Continue writing 25 more spans AND broadcast another ALTER TABLE while killed node is DOWN!
        mid_outage_spans = [
            make_span_dict(f"mr_mid_outage_{i}", output_text=f"multiraft mid-outage span #{i}")
            for i in range(25)
        ]
        # Retry briefly while Coordinator refreshes leader route
        ingested_mid = False
        last_mid_err = ""
        for _ in range(25):
            st_mid, _, raw_mid = http_json(
                coord_http_url, "POST", "/api/v1/spans/batch", mid_outage_spans
            )
            if st_mid in (200, 201, 202):
                ingested_mid = True
                break
            last_mid_err = f"HTTP {st_mid}: {raw_mid}"
            time.sleep(0.2)
        if not ingested_mid:
            raise RuntimeError(f"Mid-outage Coordinator ingest failed: {last_mid_err}")

        sql_query(
            coord_http_url,
            "ALTER TABLE mr_sandbox_evo RENAME COLUMN region TO aws_region",
        )

        # Restart the SIGKILLed replica with its original data dir & ports
        restarted_proc, restarted_log = spawn_replica(leader1_idx)
        node_procs[leader1_idx] = restarted_proc
        wait_for_health(
            f"http://{http_addrs[leader1_idx]}",
            timeout_secs=20.0,
            proc=restarted_proc,
            log_path=restarted_log,
        )
        details.append(f"Restarted killed replica node-{leader1_idx + 1}")

        # Verify 0 lost committed spans (all 55 spans!) and schema consistency on Coordinator AND restarted node!
        expected_total = 55
        caught_up = False
        catchup_deadline = time.monotonic() + 20.0
        restarted_count = 0
        restarted_has_renamed_col = False
        while time.monotonic() < catchup_deadline:
            try:
                cnt_res = sql_query(f"http://{http_addrs[leader1_idx]}", "SELECT count() FROM spans")
                restarted_count = int(row_value(extract_rows(cnt_res)[0], cnt_res.get("columns", []), "count", 0))
                desc_res = sql_query(f"http://{http_addrs[leader1_idx]}", "DESCRIBE mr_sandbox_evo")
                desc_dump = json.dumps(desc_res)
                restarted_has_renamed_col = "aws_region" in desc_dump
                if restarted_count == expected_total and restarted_has_renamed_col:
                    caught_up = True
                    break
            except Exception:
                pass
            time.sleep(0.2)

        coord_cnt_res = sql_query(coord_http_url, "SELECT count() FROM spans")
        coord_count = int(
            row_value(extract_rows(coord_cnt_res)[0], coord_cnt_res.get("columns", []), "count", 0)
        )
        metrics["committed_spans_expected"] = expected_total
        metrics["coordinator_spans_observed"] = coord_count
        metrics["restarted_node_spans_observed"] = restarted_count
        metrics["lost_spans"] = max(0, expected_total - min(coord_count, restarted_count))
        metrics["schema_consistent_after_restart"] = restarted_has_renamed_col

        if coord_count != expected_total or not caught_up:
            raise RuntimeError(
                f"Post-recovery mismatch: expected={expected_total}, coord={coord_count}, "
                f"restarted_node={restarted_count}, renamed_col={restarted_has_renamed_col}"
            )

        # Also check built-in spans extension column survived on all 3 replicas
        for idx in range(3):
            sp_desc = json.dumps(sql_query(f"http://{http_addrs[idx]}", "DESCRIBE spans"))
            if "mr_deploy_ring" not in sp_desc:
                raise RuntimeError(f"Replica node-{idx + 1} missing spans extension `mr_deploy_ring`")

        details.append(
            f"Verified 0 lost committed spans ({coord_count}/{expected_total}) & 100% DDL schema consistency across all 3 replicas"
        )
        gate_c_title = (
            "3-Node Multi-Raft + Coordinator (HTTP & TCP :9000) + SIGKILL Failover"
            if tcp_check_ok
            else "3-Node Multi-Raft + Coordinator (HTTP only; TCP :9000 skipped) + SIGKILL Failover"
        )
        return GateResult(
            gate="C",
            title=gate_c_title,
            passed=True,
            duration_secs=round(time.monotonic() - t0, 3),
            metrics=metrics,
            details=details,
        )
    except Exception as e:
        return GateResult(
            gate="C",
            title="3-Node Multi-Raft + Coordinator (HTTP & TCP :9000) + SIGKILL Failover",
            passed=False,
            duration_secs=round(time.monotonic() - t0, 3),
            metrics=metrics,
            details=details,
            error=str(e),
        )
    finally:
        if coord_proc is not None:
            sandbox.stop_proc(coord_proc)
        for p in node_procs:
            if p is not None:
                sandbox.stop_proc(p)


# ── Gate D: 2-Pod Stateless S3 Mode ───────────────────────────────────────────
# Checks each pod's --data-dir only. A stateless pod keeps its WAL and evaluation store in a
# per-process scratch directory under the system temp directory, which this gate does not inspect.


def find_local_wal_or_tseg(root: Path) -> List[str]:
    found: List[str] = []
    if not root.exists():
        return found
    for dirpath, _, filenames in os.walk(root):
        for fn in filenames:
            if fn.endswith(".wal") or fn.endswith(".tseg"):
                found.append(str(Path(dirpath) / fn))
    return found


def run_gate_d(sandbox: SandboxManager, bin_path: Path) -> GateResult:
    t0 = time.monotonic()
    details: List[str] = []
    metrics: Dict[str, Any] = {}
    pod_a: Optional[subprocess.Popen[bytes]] = None
    pod_b: Optional[subprocess.Popen[bytes]] = None
    try:
        port_a, port_b = pick_free_ports(2)
        dir_a = sandbox.subdir("gate_d_pod_a")
        dir_b = sandbox.subdir("gate_d_pod_b")
        shared_s3 = sandbox.subdir("gate_d_shared_s3")
        url_a = f"http://127.0.0.1:{port_a}"
        url_b = f"http://127.0.0.1:{port_b}"

        env_s3 = {"TRAJECTDB_STATELESS_MANIFEST_POLL_TTL_MS": "0"}
        pod_a, log_a = sandbox.spawn(
            "gate_d_pod_a",
            [
                str(bin_path),
                "serve",
                "--node-id",
                "sandbox-stateless-writer",
                "--data-dir",
                str(dir_a),
                "--object-store-dir",
                str(shared_s3),
                "--object-store-prefix",
                "sandbox-stateless-v1",
                "--stateless-s3",
                "--stateless-s3-durability",
                "sync",
                "--stateless-s3-snapshot-every",
                "4",
                "--bind",
                f"127.0.0.1:{port_a}",
                "--workers",
                "4",
                "--drain-secs",
                "0",
                "--scrub-interval-secs",
                "0",
            ],
            env=env_s3,
        )
        pod_b, log_b = sandbox.spawn(
            "gate_d_pod_b",
            [
                str(bin_path),
                "serve",
                "--node-id",
                "sandbox-stateless-reader",
                "--data-dir",
                str(dir_b),
                "--object-store-dir",
                str(shared_s3),
                "--object-store-prefix",
                "sandbox-stateless-v1",
                "--stateless-s3",
                "--stateless-s3-durability",
                "sync",
                "--stateless-s3-snapshot-every",
                "4",
                "--bind",
                f"127.0.0.1:{port_b}",
                "--workers",
                "4",
                "--drain-secs",
                "0",
                "--scrub-interval-secs",
                "0",
            ],
            env=env_s3,
        )
        wait_for_health(url_a, timeout_secs=20.0, proc=pod_a, log_path=log_a)
        wait_for_health(url_b, timeout_secs=20.0, proc=pod_b, log_path=log_b)

        # 1. Ingest spans on Writer Pod A
        tr_keep = str(uuid.uuid4())
        tr_del = str(uuid.uuid4())
        sp_del_id = "dddddddddddddddd"
        batch = [
            make_span_dict(
                "stateless_keep_span",
                trace_id=tr_keep,
                span_id="1111111111111111",
                output_text="Activated hyperdrive_photonic_relay_7742 cleanly",
                extra_attrs={"_version": 1},
            ),
            make_span_dict(
                "stateless_delete_target",
                trace_id=tr_del,
                span_id=sp_del_id,
                output_text="ephemeral_to_be_deleted_token_9981",
                extra_attrs={"_version": 1},
            ),
        ]
        st, _, raw = http_json(url_a, "POST", "/api/v1/spans/batch", batch)
        if st not in (200, 201, 202):
            raise RuntimeError(f"Pod A stateless ingest failed ({st}): {raw}")

        # 2. Verify no .wal / .tseg files in the --data-dir of BOTH pods (scratch is not checked).
        leaked_a = find_local_wal_or_tseg(dir_a)
        leaked_b = find_local_wal_or_tseg(dir_b)
        metrics["pod_a_local_wal_tseg_files"] = len(leaked_a)
        metrics["pod_b_local_wal_tseg_files"] = len(leaked_b)
        if leaked_a or leaked_b:
            raise RuntimeError(
                f".wal/.tseg files in a stateless --data-dir! Pod A={leaked_a}, Pod B={leaked_b}"
            )
        details.append("Verified no .wal and no .tseg files in the --data-dir of Pod A & Pod B")

        # 3. Cross-pod SQL & SEARCH_TEXT on Reader Pod B
        q_b = sql_query(url_b, "SELECT name FROM spans ORDER BY name ASC")
        b_rows = extract_rows(q_b)
        if len(b_rows) != 2:
            raise RuntimeError(f"Pod B expected 2 spans from S3, got: {q_b}")

        search_b = sql_query(
            url_b,
            "SELECT name, output_text FROM spans WHERE SEARCH_TEXT('hyperdrive_photonic_relay_7742')",
        )
        s_rows = extract_rows(search_b)
        if len(s_rows) != 1 or "stateless_keep_span" not in json.dumps(s_rows):
            raise RuntimeError(f"Pod B cross-pod SEARCH_TEXT mismatch: {search_b}")
        metrics["cross_pod_search_text_hits"] = len(s_rows)
        details.append("Cross-pod SEARCH_TEXT on Pod B matched S3 .tidx FST index")

        # 4. Cross-pod delete via LWW tombstone on Pod A -> verify Pod B no longer returns deleted span
        tombstone = [
            make_span_dict(
                "stateless_delete_target",
                trace_id=tr_del,
                span_id=sp_del_id,
                output_text="tombstoned",
                extra_attrs={"_version": 2, "is_deleted": True},
            )
        ]
        st_del, _, raw_del = http_json(url_a, "POST", "/api/v1/spans/batch", tombstone)
        if st_del not in (200, 201, 202):
            raise RuntimeError(f"Pod A tombstone delete failed ({st_del}): {raw_del}")

        after_del_b = sql_query(url_b, "SELECT name FROM spans ORDER BY name ASC")
        after_rows = extract_rows(after_del_b)
        if len(after_rows) != 1 or "stateless_keep_span" not in json.dumps(after_rows):
            raise RuntimeError(
                f"Pod B did not observe cross-pod tombstone delete: {after_del_b}"
            )
        metrics["cross_pod_delete_verified"] = True
        details.append("Cross-pod LWW tombstone delete immediately visible on Pod B")

        # 5. Cross-pod catalog sync: Pod A creates & evolves a custom table (persisted to S3 stateless_state/),
        #    and a freshly booted stateless replacement Pod C (brand-new empty --data-dir, sharing ONLY
        #    --object-store-dir) hydrates the full catalog + rows + spans from S3 with no .wal/.tseg
        #    files in its --data-dir.
        sql_query(
            url_a,
            "CREATE TABLE stateless_catalog_sync (id Int64, note String, _version UInt64) "
            "ENGINE = ReplacingMergeTree(_version) ORDER BY id",
        )
        sql_query(
            url_a,
            "ALTER TABLE stateless_catalog_sync ADD COLUMN env String DEFAULT 'sandbox-s3'",
        )
        sql_query(
            url_a,
            "INSERT INTO stateless_catalog_sync (id, note, _version) VALUES (1, 'synced-over-s3', 1)",
        )
        port_c = pick_free_port()
        dir_c = sandbox.subdir("gate_d_pod_c")
        url_c = f"http://127.0.0.1:{port_c}"
        pod_c, log_c = sandbox.spawn(
            "gate_d_pod_c",
            [
                str(bin_path),
                "serve",
                "--node-id",
                "sandbox-stateless-hydrator",
                "--data-dir",
                str(dir_c),
                "--object-store-dir",
                str(shared_s3),
                "--object-store-prefix",
                "sandbox-stateless-v1",
                "--stateless-s3",
                "--stateless-s3-durability",
                "sync",
                "--stateless-s3-snapshot-every",
                "4",
                "--bind",
                f"127.0.0.1:{port_c}",
                "--workers",
                "4",
                "--drain-secs",
                "0",
                "--scrub-interval-secs",
                "0",
            ],
            env=env_s3,
        )
        try:
            wait_for_health(url_c, timeout_secs=20.0, proc=pod_c, log_path=log_c)
            res_c = sql_query(url_c, "SELECT id, note, env FROM stateless_catalog_sync")
            if len(extract_rows(res_c)) != 1 or "sandbox-s3" not in json.dumps(res_c):
                raise RuntimeError(f"Pod C failed to hydrate catalog from S3: {res_c}")
            sp_c = sql_query(url_c, "SELECT name FROM spans ORDER BY name ASC")
            if len(extract_rows(sp_c)) != 1 or "stateless_keep_span" not in json.dumps(sp_c):
                raise RuntimeError(f"Pod C failed to see post-delete spans from S3: {sp_c}")
            leaked_c = find_local_wal_or_tseg(dir_c)
            if leaked_c:
                raise RuntimeError(f".wal/.tseg files in Pod C --data-dir! C={leaked_c}")
            metrics["pod_c_local_wal_tseg_files"] = 0
        finally:
            sandbox.stop_proc(pod_c)
        metrics["cross_pod_catalog_sync_verified"] = True
        details.append("Cross-pod custom table + ALTER TABLE catalog hydrated cleanly on fresh stateless pod over S3")

        # Re-verify no .wal / .tseg in each --data-dir after all writes, deletes, queries, and catalog sync
        leaked_a2 = find_local_wal_or_tseg(dir_a)
        leaked_b2 = find_local_wal_or_tseg(dir_b)
        if leaked_a2 or leaked_b2:
            raise RuntimeError(f"Post-workload .wal/.tseg files in a --data-dir! A={leaked_a2}, B={leaked_b2}")

        s3_files = sum(len(f) for _, _, f in os.walk(shared_s3))
        metrics["shared_s3_object_count"] = s3_files

        return GateResult(
            gate="D",
            title="2-Pod Stateless S3 Mode (Sync Durability + SEARCH_TEXT + Deletes + Catalog Sync)",
            passed=True,
            duration_secs=round(time.monotonic() - t0, 3),
            metrics=metrics,
            details=details,
        )
    except Exception as e:
        return GateResult(
            gate="D",
            title="2-Pod Stateless S3 Mode",
            passed=False,
            duration_secs=round(time.monotonic() - t0, 3),
            metrics=metrics,
            details=details,
            error=str(e),
        )
    finally:
        if pod_a is not None:
            sandbox.stop_proc(pod_a)
        if pod_b is not None:
            sandbox.stop_proc(pod_b)


# ── Gate E: Unified Atomic BLAKE3 Backup -> Verify -> Restore ─────────────────


# (label, sql) pairs that run on the source before the backup and on the restored server.
GATE_E_STATE_QUERIES: Tuple[Tuple[str, str], ...] = (
    (
        "definitions",
        "SELECT database, name, engine, sorting_key, partition_key, primary_key, create_table_query "
        "FROM system.tables WHERE database != 'system' ORDER BY database, name",
    ),
    ("migrations", "SELECT version, name, checksum FROM system.migrations ORDER BY version"),
    (
        "spans",
        "SELECT trace_id, span_id, name, model, user_id, input_tokens, output_tokens, cost_usd, output_text, "
        "start_ns, duration_ms, release_channel FROM spans ORDER BY span_id",
    ),
    ("scores", "SELECT trace_id, name, value, comment FROM scores ORDER BY name"),
    (
        "trace_sessions",
        "SELECT project_id, trace_session_id, external_session_id, first_seen, is_deleted "
        "FROM trace_sessions FINAL ORDER BY trace_session_id",
    ),
    ("traces", "SELECT id, project_id, name, session_id FROM traces FINAL ORDER BY id"),
    (
        "spans_per_session",
        "SELECT trace_session_id, countMerge(span_count) AS cnt, sumMerge(total_tokens_sum) AS tokens "
        "FROM spans_per_session GROUP BY trace_session_id ORDER BY trace_session_id",
    ),
    ("backup_evo_tbl", "SELECT id, label, dc_region FROM backup_evo_tbl ORDER BY id"),
)


GateEState = Dict[str, List[Dict[str, Any]]]


def read_gate_e_state(run_sql: Callable[[str], Dict[str, Any]]) -> GateEState:
    """Rows as {column: value}, because the server may answer with lists or with objects."""
    state: GateEState = {}
    for label, sql in GATE_E_STATE_QUERIES:
        res = run_sql(sql)
        columns = [str(c) for c in (res.get("columns") or [])]
        rows = extract_rows(res)
        if any(not isinstance(row, dict) and len(row) != len(columns) for row in rows):
            raise RuntimeError(f"Gate E cannot name the columns of {label}: {columns}")
        state[label] = [dict(row) if isinstance(row, dict) else dict(zip(columns, row)) for row in rows]
    return state


def check_gate_e_source(state: GateEState) -> None:
    """Refuse a source where a lost or changed object would compare as equal."""
    for label, rows in state.items():
        if not rows:
            raise RuntimeError(f"Gate E source has no rows in {label}; the comparison would prove nothing")
    if sum(int(row["cnt"]) for row in state["spans_per_session"]) < 1:
        raise RuntimeError("Gate E source rollup spans_per_session counts 0 spans before the backup")
    for row in state["definitions"]:
        # The server reports no DDL for some of its own Native tables, but always for these two.
        native = str(row["engine"]).startswith("Native") and row["name"] not in ("spans", "scores")
        if not row["create_table_query"] and not native:
            raise RuntimeError(f"Gate E source reports no create_table_query for {row['name']}")


def compare_gate_e_state(source: GateEState, restored: GateEState) -> None:
    """Raise on the first difference and name the objects or the row that differ."""
    before = {f"{row['database']}.{row['name']}": row for row in source["definitions"]}
    after = {f"{row['database']}.{row['name']}": row for row in restored["definitions"]}
    problems = {
        "missing": sorted(set(before) - set(after)),
        "extra": sorted(set(after) - set(before)),
        "changed": sorted(name for name in set(before) & set(after) if before[name] != after[name]),
    }
    if any(problems.values()):
        listed = ", ".join(f"{kind} {names}" for kind, names in problems.items() if names)
        raise RuntimeError(f"Restored definitions differ from the source: {listed}")
    for label, rows in source.items():
        if restored[label] != rows:
            pairs = itertools.zip_longest(rows, restored[label])
            want, got = next((w, g) for w, g in pairs if w != g)
            raise RuntimeError(
                f"Restored {label} differ from the source ({len(restored[label])} rows, expected {len(rows)}): "
                f"{got} != {want}"
            )


def run_gate_e(
    sandbox: SandboxManager,
    bin_path: Path,
    migrations_dir: Path,
) -> GateResult:
    t0 = time.monotonic()
    details: List[str] = []
    metrics: Dict[str, Any] = {}
    src_proc: Optional[subprocess.Popen[bytes]] = None
    dst_proc: Optional[subprocess.Popen[bytes]] = None
    try:
        discover_sql_migrations(migrations_dir)
        src_port, dst_port = pick_free_ports(2)
        src_dir = sandbox.subdir("gate_e_src_data")
        # Online `backup --url` takes a plain name and writes under <data_dir>/backups/<name> on
        # the server; it refuses a path-like --out.
        backup_name = "gate_e_snap"
        backup_dir = src_dir / "backups" / backup_name
        dst_dir = sandbox.subdir("gate_e_restored_data")
        shutil.rmtree(dst_dir, ignore_errors=True)

        # Online backup returns 401 on a server without authentication, so the source runs with
        # an admin API key. The restored server uses the same keys file, so one key works on both.
        api_key = secrets.token_hex(32)
        keys_file = sandbox.root_dir / "gate_e_api_keys"
        keys_file.write_text(f"admin:{api_key}\n")
        os.chmod(keys_file, 0o600)
        cli_env = {"TRAJECTDB_API_KEY": api_key}

        src_url = f"http://127.0.0.1:{src_port}"
        dst_url = f"http://127.0.0.1:{dst_port}"

        def src_sql(sql: str) -> Dict[str, Any]:
            return sql_query(src_url, sql, api_key=api_key)

        def dst_sql(sql: str) -> Dict[str, Any]:
            return sql_query(dst_url, sql, api_key=api_key)

        # A leftover snapshot from an earlier run in the same sandbox would not be a fresh backup.
        shutil.rmtree(backup_dir, ignore_errors=True)

        src_proc, src_log = sandbox.spawn(
            "gate_e_src",
            [
                str(bin_path),
                "serve",
                "--data",
                str(src_dir),
                "--node-id",
                "sandbox-backup-src",
                "--bind",
                f"127.0.0.1:{src_port}",
                "--workers",
                "4",
                "--drain-secs",
                "0",
                "--scrub-interval-secs",
                "0",
                "--api-keys-file",
                str(keys_file),
            ],
        )
        wait_for_health(src_url, timeout_secs=20.0, proc=src_proc, log_path=src_log)

        # 1. Apply migrations (populates system.migrations, MVs, dictionaries, tables)
        up_res = run_cli(
            bin_path,
            ["migrate", "up", "--dir", str(migrations_dir), "--url", src_url],
            env=cli_env,
        )
        if up_res.returncode != 0:
            raise RuntimeError(f"Gate E migrate up failed: {up_res.stderr or up_res.stdout}")

        # 2. Populate spans + built-in spans extension (explicit attribute on span_0, default fallback on span_1..9)
        src_sql(
            "ALTER TABLE spans ADD COLUMN IF NOT EXISTS release_channel String DEFAULT 'stable'",
        )
        proj_id = str(uuid.uuid4())
        tr_id = str(uuid.uuid4())
        sess_id = str(uuid.uuid4())
        spans_batch = [
            make_span_dict(
                f"backup_span_{i}",
                trace_id=tr_id,
                project_id=proj_id,
                session_id=sess_id,
                output_text=f"atomic blake3 backup payload #{i}",
                extra_attrs={"release_channel": "canary-e"} if i == 0 else None,
            )
            for i in range(10)
        ]
        st, _, raw = http_json(
            src_url, "POST", "/api/v1/spans/batch", spans_batch, api_key=api_key
        )
        if st not in (200, 201, 202):
            raise RuntimeError(f"Gate E spans ingest failed ({st}): {raw}")

        # 3. Populate scores
        score_payload = {
            "trace_id": tr_id,
            "name": "accuracy",
            "value": 0.97,
            "comment": "sandbox backup verification score",
        }
        st_sc, _, raw_sc = http_json(
            src_url, "POST", "/api/v1/scores", score_payload, api_key=api_key
        )
        if st_sc not in (200, 201, 202):
            raise RuntimeError(f"Gate E score ingest failed ({st_sc}): {raw_sc}")

        # 4. Populate trace_sessions + trace_dict & reload dictionaries
        src_sql(
            f"INSERT INTO trace_sessions (project_id, trace_session_id, external_session_id, first_seen, is_deleted) "
            f"VALUES ('{proj_id}', '{sess_id}', 'backup-verified-session', '2026-01-20 00:00:00.000000', 0)",
        )
        src_sql(
            f"INSERT INTO traces (id, project_id, name, session_id, created_at) "
            f"VALUES ('{tr_id}', '{proj_id}', 'backup-verified-trace', '{sess_id}', '2026-01-20 00:00:00')",
        )
        src_sql("SYSTEM RELOAD DICTIONARIES")

        # 5. Populate disk-backed .ctseg evolved custom table
        src_sql(
            "CREATE TABLE backup_evo_tbl (id Int64, label String, _version UInt64) "
            "ENGINE = ReplacingMergeTree(_version) ORDER BY id",
        )
        src_sql(
            "INSERT INTO backup_evo_tbl (id, label, _version) VALUES (1, 'one', 1), (2, 'two', 1), (3, 'three', 1)",
        )
        src_sql("OPTIMIZE TABLE backup_evo_tbl FINAL")
        src_sql(
            "ALTER TABLE backup_evo_tbl ADD COLUMN region String DEFAULT 'us-west'",
        )
        src_sql(
            "ALTER TABLE backup_evo_tbl RENAME COLUMN region TO dc_region",
        )
        src_sql(
            "ALTER TABLE backup_evo_tbl UPDATE dc_region = 'ap-south' WHERE id = 2",
        )
        src_sql("OPTIMIZE TABLE spans FINAL")
        src_sql("OPTIMIZE TABLE backup_evo_tbl FINAL")

        # Capture the source state. The backup must not start from an empty one.
        source_state = read_gate_e_state(src_sql)
        check_gate_e_source(source_state)

        # 6. Run live `trajectdb backup --url ... --out ...`
        b_t0 = time.monotonic()
        b_res = run_cli(
            bin_path,
            ["backup", "--url", src_url, "--out", backup_name],
            env=cli_env,
        )
        if b_res.returncode != 0:
            raise RuntimeError(
                f"trajectdb backup failed (rc={b_res.returncode}):\n{b_res.stdout}\n{b_res.stderr}"
            )
        server_note = "backup written on the server at '"
        noted = [
            line.split(server_note, 1)[1].split("'", 1)[0]
            for line in b_res.stdout.splitlines()
            if server_note in line
        ]
        if len(noted) != 1 or Path(noted[0]).resolve() != backup_dir.resolve():
            raise RuntimeError(
                f"trajectdb backup did not report the server path {backup_dir}:\n{b_res.stdout}"
            )
        if not (backup_dir / "BACKUP_MANIFEST.json").is_file():
            raise RuntimeError(f"trajectdb backup left no BACKUP_MANIFEST.json in {backup_dir}")
        metrics["backup_ms"] = round((time.monotonic() - b_t0) * 1000.0, 2)
        details.append(f"Atomic BLAKE3 backup completed in {metrics['backup_ms']} ms")

        # 7. Verify EVERY BLAKE3 hash via `trajectdb verify-backup`
        v_t0 = time.monotonic()
        v_res = run_cli(bin_path, ["verify-backup", "--backup", str(backup_dir)])
        if v_res.returncode != 0:
            raise RuntimeError(
                f"trajectdb verify-backup failed (rc={v_res.returncode}):\n{v_res.stdout}\n{v_res.stderr}"
            )
        metrics["verify_backup_ms"] = round((time.monotonic() - v_t0) * 1000.0, 2)
        details.append(f"verify-backup passed all BLAKE3 hashes in {metrics['verify_backup_ms']} ms")

        # 8. Restore into a completely clean directory via `trajectdb restore`
        r_t0 = time.monotonic()
        r_res = run_cli(
            bin_path, ["restore", "--backup", str(backup_dir), "--data-dir", str(dst_dir)]
        )
        if r_res.returncode != 0:
            raise RuntimeError(
                f"trajectdb restore failed (rc={r_res.returncode}):\n{r_res.stdout}\n{r_res.stderr}"
            )
        metrics["restore_ms"] = round((time.monotonic() - r_t0) * 1000.0, 2)
        details.append(f"Restored backup into clean directory in {metrics['restore_ms']} ms")

        # Stop source node before booting restored node
        sandbox.stop_proc(src_proc)
        src_proc = None

        # 9. Boot fresh server from restored dir and compare it with the source
        dst_proc, dst_log = sandbox.spawn(
            "gate_e_restored",
            [
                str(bin_path),
                "serve",
                "--data",
                str(dst_dir),
                "--node-id",
                "sandbox-backup-restored",
                "--bind",
                f"127.0.0.1:{dst_port}",
                "--workers",
                "4",
                "--drain-secs",
                "0",
                "--scrub-interval-secs",
                "0",
                "--api-keys-file",
                str(keys_file),
            ],
        )
        wait_for_health(dst_url, timeout_secs=20.0, proc=dst_proc, log_path=dst_log)

        # Read the restored state before the view probe below adds its span.
        restored_state = read_gate_e_state(dst_sql)
        compare_gate_e_state(source_state, restored_state)
        dst_ext = extract_rows(
            dst_sql("SELECT name, release_channel FROM spans WHERE name = 'backup_span_0'")
        )
        dst_ext_default = extract_rows(
            dst_sql("SELECT name, release_channel FROM spans WHERE name = 'backup_span_1'")
        )
        dst_dict = extract_rows(
            dst_sql(
                f"SELECT dictGetOrDefault('trace_dict', 'name', '{tr_id}', 'missing')",
            )
        )
        dst_sps_before_rows = extract_rows(
            dst_sql(
                f"SELECT countMerge(span_count) AS cnt FROM spans_per_session WHERE project_id = '{proj_id}'"
            )
        )

        if "canary-e" not in json.dumps(dst_ext) or "stable" not in json.dumps(dst_ext_default):
            raise RuntimeError(
                f"Restored spans extension column mismatch: explicit={dst_ext}, default={dst_ext_default}"
            )
        if "backup-verified-trace" not in json.dumps(dst_dict):
            raise RuntimeError(f"Restored dictionary lookup mismatch: {dst_dict}")
        # Verify restored materialized view still fires on newly ingested spans.
        before_mv_cnt = (
            int(row_value(dst_sps_before_rows[0], [], "cnt", 0)) if dst_sps_before_rows else 0
        )
        post_mv_span = make_span_dict(
            "backup_post_restore_mv_probe",
            trace_id=tr_id,
            project_id=proj_id,
            session_id=sess_id,
            input_tokens=42,
            output_tokens=18,
            cost_usd=0.001,
        )
        st_post, _, raw_post = http_json(
            dst_url, "POST", "/api/v1/spans/batch", [post_mv_span], api_key=api_key
        )
        if st_post not in (200, 201, 202):
            raise RuntimeError(f"Gate E post-restore MV probe ingest failed ({st_post}): {raw_post}")
        dst_sps_after_rows = extract_rows(
            dst_sql(
                f"SELECT countMerge(span_count) AS cnt FROM spans_per_session WHERE project_id = '{proj_id}'"
            )
        )
        after_mv_cnt = (
            int(row_value(dst_sps_after_rows[0], [], "cnt", 0)) if dst_sps_after_rows else 0
        )
        if after_mv_cnt <= before_mv_cnt:
            raise RuntimeError(
                f"Restored spans_per_session_mv did not increment after post-restore span ingest "
                f"(before={before_mv_cnt}, after={after_mv_cnt})"
            )

        metrics.update(
            {
                "definitions_equal": len(restored_state["definitions"]),
                "spans_equal": len(restored_state["spans"]),
                "scores_equal": len(restored_state["scores"]),
                "trace_sessions_equal": len(restored_state["trace_sessions"]),
                "custom_table_rows_equal": len(restored_state["backup_evo_tbl"]),
                "migrations_equal": len(restored_state["migrations"]),
                "spans_extension_restored": True,
                "dictionary_restored": True,
                "mv_restored": True,
                "mv_post_restore_before_cnt": before_mv_cnt,
                "mv_post_restore_after_cnt": after_mv_cnt,
            }
        )
        details.append(
            "Restored server equals the source in names, engines, keys and reported DDL of "
            f"{metrics['definitions_equal']} tables, views and dictionaries (the DDL of a view leaves out its "
            f"WHERE filter), and in all seeded rows: {metrics['spans_equal']} spans, {metrics['scores_equal']} "
            f"scores, {metrics['trace_sessions_equal']} sessions, {len(restored_state['traces'])} traces, "
            f"{metrics['custom_table_rows_equal']} evolved .ctseg rows, {metrics['migrations_equal']} migrations. "
            "The spans extension and the dictionary answer, and the restored view counts a new span"
        )
        return GateResult(
            gate="E",
            title="Unified Atomic BLAKE3 Backup -> Verify-Backup -> Restore Equality",
            passed=True,
            duration_secs=round(time.monotonic() - t0, 3),
            metrics=metrics,
            details=details,
        )
    except Exception as e:
        return GateResult(
            gate="E",
            title="Unified Atomic BLAKE3 Backup -> Verify-Backup -> Restore Equality",
            passed=False,
            duration_secs=round(time.monotonic() - t0, 3),
            metrics=metrics,
            details=details,
            error=str(e),
        )
    finally:
        if src_proc is not None:
            sandbox.stop_proc(src_proc)
        if dst_proc is not None:
            sandbox.stop_proc(dst_proc)


# ── Gate F: Sustained Concurrent Stress & RSS Stability Soak ──────────────────


def summarize_rss(
    samples: List[Tuple[float, float]], warmup_cutoff: float, max_growth_mb: float
) -> Dict[str, Any]:
    """RSS figures of one process from its (elapsed seconds, MiB) samples.

    The steady-state baseline is the first sample after the midpoint, when the initial compaction, the
    FST index and the query arenas have warmed up.
    """
    values = [mb for _, mb in samples]
    steady = [mb for elapsed, mb in samples if elapsed >= warmup_cutoff]
    baseline = steady[0] if len(steady) >= 2 else None
    return {
        "initial_mb": values[0] if values else None,
        "peak_mb": max(values) if values else None,
        "final_mb": values[-1] if values else None,
        "baseline_mb": baseline,
        "growth_mb": round(steady[-1] - baseline, 2) if baseline is not None else None,
        "ceiling_mb": round(max(1536.0, baseline + max_growth_mb * 2.0), 2) if baseline is not None else None,
        "sample_count": len(values),
        "post_warmup_sample_count": len(steady),
    }


def run_gate_f(
    sandbox: SandboxManager,
    bin_path: Path,
    soak_secs: float,
    writers: int,
    readers: int,
    max_rss_growth_mb: float,
    cluster_url: Optional[str] = None,
    api_key: Optional[str] = None,
    cluster_health_url: Optional[str] = None,
    worker_join_timeout_secs: Optional[float] = None,
    rss_sample_interval_secs: float = GATE_F_RSS_SAMPLE_INTERVAL_SECS,
    maintenance_interval_secs: Optional[float] = None,
    skip_native_tcp: bool = False,
    skip_rss_check: bool = False,
) -> GateResult:
    t0 = time.monotonic()
    details: List[str] = []
    metrics: Dict[str, Any] = {}
    rss_title_suffix = " (RSS not measured)" if skip_rss_check else ""
    proc: Optional[subprocess.Popen[bytes]] = None
    try:
        if soak_secs <= 0:
            raise ValueError(f"soak_secs must be positive, got {soak_secs}")
        if max_rss_growth_mb < 0:
            raise ValueError(f"max_rss_growth_mb must be non-negative, got {max_rss_growth_mb}")
        if rss_sample_interval_secs <= 0:
            raise ValueError(
                f"rss_sample_interval_secs must be positive, got {rss_sample_interval_secs}"
            )
        min_soak_for_rss = rss_sample_interval_secs * 3.0
        if soak_secs < min_soak_for_rss and not skip_rss_check:
            raise ValueError(
                f"soak_secs={soak_secs} is too short to collect at least 2 post-warmup RSS "
                f"samples at rss_sample_interval_secs={rss_sample_interval_secs} "
                f"(require soak_secs >= {min_soak_for_rss:g})"
            )
        join_timeout_secs = (
            GATE_F_WORKER_JOIN_TIMEOUT_SECS
            if worker_join_timeout_secs is None
            else worker_join_timeout_secs
        )
        if join_timeout_secs <= 0:
            raise ValueError(
                f"worker_join_timeout_secs must be positive, got {join_timeout_secs}"
            )
        if skip_rss_check and not cluster_url:
            raise ValueError("--skip-rss-check requires --cluster-url")
        # One URL per server process. A list without any URL must not pass as "every target is fine".
        health_targets = list(
            dict.fromkeys(url.strip() for url in (cluster_health_url or "").split(",") if url.strip())
        )
        if cluster_url and not skip_rss_check and not health_targets:
            metrics["rss_source"] = "cluster_health_url"
            metrics["rss_sample_count"] = 0
            metrics["rss_post_warmup_sample_count"] = 0
            metrics["rss_steady_state_growth_mb"] = None
            raise RuntimeError(
                "Cluster-mode Gate F requires --cluster-health-url exposing process RSS metrics "
                "(e.g. process_resident_memory_bytes on /metrics); refusing to pass unmeasured"
            )
        tcp_port: Optional[int] = None
        if cluster_url:
            base_url = cluster_url.rstrip("/")
        else:
            http_port, tcp_port = pick_free_ports(2)
            data_dir = sandbox.subdir("gate_f_soak_data")
            base_url = f"http://127.0.0.1:{http_port}"
            proc, log_path = sandbox.spawn(
                "gate_f_soak_server",
                [
                    str(bin_path),
                    "serve",
                    "--data",
                    str(data_dir),
                    "--node-id",
                    "sandbox-soak",
                    "--bind",
                    f"127.0.0.1:{http_port}",
                    "--clickhouse-tcp-port",
                    str(tcp_port),
                    "--workers",
                    "8",
                    "--block-cache-mb",
                    "64",
                    "--max-query-memory-mb",
                    "256",
                    "--drain-secs",
                    "0",
                    "--scrub-interval-secs",
                    "0",
                ],
            )
            wait_for_health(base_url, timeout_secs=20.0, proc=proc, log_path=log_path)
            wait_for_tcp_port("127.0.0.1", tcp_port, timeout_secs=15.0)

        # Prepare custom table for mixed HTTP + TCP + maintenance soak
        sql_query(
            base_url,
            "CREATE TABLE IF NOT EXISTS soak_events "
            "(id Int64, worker String, payload String, _version UInt64) "
            "ENGINE = ReplacingMergeTree(_version) ORDER BY id",
            api_key=api_key,
        )
        sql_query(
            base_url,
            "INSERT INTO soak_events (id, worker, payload, _version) "
            "VALUES (0, 'warmup', 'soak-warmup', 1)",
            api_key=api_key,
        )
        # Pre-seed a realistic warmup baseline & run 1 compaction so RSS baseline reflects
        # warmed-up engine buffers, FST index, and block cache before measuring leak growth.
        models = ("gpt-4o", "claude-3-7-sonnet", "gemini-2-5-pro")
        # The tag keeps the counts of this run apart from older data and from other writers in a cluster.
        run_tag = uuid.uuid4().hex[:8]
        needles = [f"soak_needle_{run_tag}_{i}" for i in range(GATE_F_NEEDLES)]
        warmup_spans = 0
        warmup_hits = {needle: 0 for needle in needles}
        for b in range(20):
            tid = str(uuid.uuid4())
            batch = [
                make_span_dict(
                    f"soak_warmup_{j}_{run_tag}",
                    trace_id=tid,
                    model=models[(b + j) % len(models)],
                    user_id=f"soak-user-{j % 10}",
                    output_text=f"{needles[(b + j) % GATE_F_NEEDLES]} agent step completed cleanly",
                )
                for j in range(10)
            ]
            st_w, _, raw_w = http_json(base_url, "POST", "/api/v1/spans/batch", batch, api_key=api_key)
            if st_w not in (200, 201, 202):
                raise RuntimeError(f"Soak warmup failed ({st_w}): {raw_w}")
            warmup_spans += len(batch)
            for j in range(len(batch)):
                warmup_hits[needles[(b + j) % GATE_F_NEEDLES]] += 1

        def read_count(sql: str, primary: bool = False) -> int:
            """Run a query with a `count() AS n` column. No row at all is a count of 0."""
            res = sql_query(
                base_url,
                sql,
                api_key=api_key,
                timeout=GATE_F_SQL_READ_TIMEOUT_SECS,
                extra_headers=GATE_F_PRIMARY_READ_HEADERS if primary else None,
            )
            return count_value(res, "n") if extract_rows(res) else 0

        def settled_count(read: Callable[[], int], floor: int) -> int:
            """Read until the count reaches `floor`. Only a cluster gets time for that."""
            deadline = time.monotonic() + (GATE_F_CLUSTER_VISIBILITY_SECS if cluster_url else 0.0)
            while True:
                count = read()
                if count >= floor or time.monotonic() >= deadline:
                    return count
                time.sleep(0.25)

        def needle_sql(needle: str) -> str:
            return f"SELECT count() AS n FROM spans WHERE SEARCH_TEXT('{needle}')"

        def too_few(what: str, count: int, floor: int) -> RuntimeError:
            return RuntimeError(f"{what} found {count} rows, expected at least {floor}")

        # Routine compaction: no FINAL. `OPTIMIZE TABLE spans FINAL` is the operator full LWW
        # reconcile; a cluster coordinator (`cluster_url`) refuses it.
        sql_query(base_url, "OPTIMIZE TABLE spans", api_key=api_key, timeout=GATE_F_MAINT_OP_TIMEOUT_SECS)
        sql_query(base_url, "OPTIMIZE TABLE soak_events FINAL", api_key=api_key, timeout=GATE_F_MAINT_OP_TIMEOUT_SECS)
        sql_query(base_url, "SELECT model, count(), sum(input_tokens) FROM spans GROUP BY model LIMIT 10", api_key=api_key)
        for needle, floor in warmup_hits.items():
            hits = settled_count(lambda needle=needle: read_count(needle_sql(needle)), floor)
            if hits < floor:
                raise too_few(f"SEARCH_TEXT {needle} after the warmup compaction", hits, floor)

        has_driver, _ = check_clickhouse_driver_available()
        has_uv = shutil.which("uv") is not None
        use_tcp_writer = False
        use_uv_tcp_writer = False
        tcp_writer_skipped = False
        if tcp_port is not None:
            if skip_native_tcp:
                tcp_writer_skipped = True
                details.append("Native TCP writer skipped (--skip-native-tcp)")
            elif has_driver:
                use_tcp_writer = True
            elif has_uv:
                use_tcp_writer = True
                use_uv_tcp_writer = True
            else:
                raise RuntimeError(
                    "Gate F embedded mode requires `clickhouse-driver` or `uv` for the Native TCP writer "
                    "(or pass --skip-native-tcp to explicitly run HTTP-only soak)"
                )

        local_pid = proc.pid if proc is not None else None
        rss_targets = health_targets if cluster_url else ["local process"]
        if skip_rss_check:
            rss_source, rss_targets = "skipped", []
        else:
            rss_source = "cluster_health_url" if cluster_url else "local_pid"
        targets_without_gauge: set[str] = set()

        def sample_current_rss_mb(target: str) -> Optional[float]:
            if not cluster_url:
                assert local_pid is not None
                return sample_rss_mb(local_pid)
            val, reason = probe_cluster_rss_mb(target)
            if reason == "no_rss_gauge":
                targets_without_gauge.add(target)
            return val

        stop_event = threading.Event()
        stats_lock = threading.Lock()
        write_lat_ms: List[float] = []
        read_lat_ms: List[float] = []
        errors: List[str] = []
        counters = {
            "http_write_ops": 0,
            "tcp_write_ops": 0,
            "spans_written": warmup_spans,
            "custom_rows_written": 0,
            "sql_read_ops": 0,
            "search_text_ops": 0,
            "optimize_ops": 0,
            "check_table_ops": 0,
        }
        rss_samples_mb: Dict[str, List[Tuple[float, float]]] = {target: [] for target in rss_targets}
        soak_start_ref = [time.monotonic()]

        def http_writer_worker(wid: int) -> None:
            seq = 0
            while not stop_event.is_set():
                seq += 1
                # Realistic multi-span trace: 5 spans sharing one trace_id & bounded agent vocabulary
                batch_trace_id = str(uuid.uuid4())
                model = models[(wid + seq) % len(models)]
                batch = [
                    make_span_dict(
                        f"soak_step_{j}_{run_tag}",
                        trace_id=batch_trace_id,
                        model=model,
                        user_id=f"soak-user-{(wid * 10 + j) % 20}",
                        output_text=f"{needles[(seq + j) % GATE_F_NEEDLES]} agent step completed cleanly",
                    )
                    for j in range(5)
                ]
                op_t0 = time.monotonic()
                try:
                    st, _, raw = http_json(
                        base_url,
                        "POST",
                        "/api/v1/spans/batch",
                        batch,
                        api_key=api_key,
                        timeout=GATE_F_HTTP_WRITE_TIMEOUT_SECS,
                    )
                    elapsed_ms = (time.monotonic() - op_t0) * 1000.0
                    if st not in (200, 201, 202):
                        with stats_lock:
                            errors.append(f"http_writer_{wid} HTTP {st}: {raw[:200]}")
                    else:
                        with stats_lock:
                            counters["http_write_ops"] += 1
                            counters["spans_written"] += len(batch)
                            write_lat_ms.append(elapsed_ms)
                except Exception as e:
                    with stats_lock:
                        errors.append(f"http_writer_{wid}: {e}")
                stop_event.wait(0.05)

        def tcp_writer_worker(wid: int) -> None:
            if use_uv_tcp_writer:
                assert tcp_port is not None
                uv_script = (
                    "import json, sys, time\n"
                    "from clickhouse_driver import Client\n"
                    "port = int(sys.argv[1]); dur = float(sys.argv[2]); wid = int(sys.argv[3])\n"
                    "c = Client(host='127.0.0.1', port=port, connect_timeout=10, send_receive_timeout=20)\n"
                    "end = time.monotonic() + dur; seq = 0; lats = []; errs = []\n"
                    "try:\n"
                    "  while time.monotonic() < end:\n"
                    "    seq += 1; t0 = time.monotonic()\n"
                    "    try:\n"
                    "      c.execute('INSERT INTO soak_events (id, worker, payload, _version) VALUES', [(wid*1000000+seq, f'tcp-w{wid}', f'soak-tcp-payload-{seq%100}', seq)])\n"
                    "      lats.append((time.monotonic() - t0) * 1000.0)\n"
                    "    except Exception as e:\n"
                    "      errs.append(str(e))\n"
                    "    time.sleep(0.05)\n"
                    "finally:\n"
                    "  c.disconnect()\n"
                    "print(json.dumps({'ops': len(lats), 'lats': lats, 'errors': errs[:5]}))\n"
                )
                try:
                    res = subprocess.run(
                        [
                            "uv",
                            "run",
                            "--quiet",
                            "--with",
                            "clickhouse-driver",
                            "python3",
                            "-c",
                            uv_script,
                            str(tcp_port),
                            str(soak_secs),
                            str(wid),
                        ],
                        capture_output=True,
                        text=True,
                        timeout=max(60.0, soak_secs + 45.0),
                    )
                    if res.returncode != 0:
                        with stats_lock:
                            errors.append(f"tcp_writer_{wid} (uv rc={res.returncode}): {(res.stderr or res.stdout)[:200]}")
                    else:
                        data = json.loads(res.stdout.strip().splitlines()[-1])
                        with stats_lock:
                            counters["tcp_write_ops"] += int(data.get("ops", 0))
                            counters["custom_rows_written"] += int(data.get("ops", 0))
                            write_lat_ms.extend(float(x) for x in data.get("lats", []))
                            for err_msg in data.get("errors", []):
                                errors.append(f"tcp_writer_{wid}: {err_msg}")
                except Exception as e:
                    with stats_lock:
                        errors.append(f"tcp_writer_{wid} (uv): {e}")
                return
            client: Any = None
            seq = 0
            try:
                from clickhouse_driver import Client  # type: ignore

                assert tcp_port is not None
                client = Client(
                    host="127.0.0.1",
                    port=tcp_port,
                    connect_timeout=GATE_F_TCP_CONNECT_TIMEOUT_SECS,
                    send_receive_timeout=GATE_F_TCP_OP_TIMEOUT_SECS,
                )
                while not stop_event.is_set():
                    seq += 1
                    row_id = wid * 1_000_000 + seq
                    op_t0 = time.monotonic()
                    try:
                        client.execute(
                            "INSERT INTO soak_events (id, worker, payload, _version) VALUES",
                            [(row_id, f"tcp-w{wid}", f"soak-tcp-payload-{seq % 100}", seq)],
                        )
                        elapsed_ms = (time.monotonic() - op_t0) * 1000.0
                        with stats_lock:
                            counters["tcp_write_ops"] += 1
                            counters["custom_rows_written"] += 1
                            write_lat_ms.append(elapsed_ms)
                    except Exception as e:
                        with stats_lock:
                            errors.append(f"tcp_writer_{wid}: {e}")
                    stop_event.wait(0.05)
            except Exception as e:
                with stats_lock:
                    errors.append(f"tcp_writer_{wid}: {e}")
            finally:
                if client is not None:
                    try:
                        client.disconnect()
                    except Exception:
                        pass

        # Each query of the readers with the lowest count that a healthy server can return.
        reader_checks: List[Tuple[str, str, str, int]] = [
            (
                "sql_read_ops",
                f"spans of model {models[0]}",
                f"SELECT model, count() AS n, sum(input_tokens) FROM spans WHERE model = '{models[0]}' "
                "GROUP BY model LIMIT 10",
                1,
            ),
            ("sql_read_ops", "soak_events", "SELECT count() AS n FROM soak_events", 1),
        ]
        needle_checks: List[Tuple[str, str, str, int]] = [
            ("search_text_ops", f"SEARCH_TEXT {needle}", needle_sql(needle), floor)
            for needle, floor in warmup_hits.items()
        ]

        def reader_worker(rid: int) -> None:
            seq = 0
            while not stop_event.is_set():
                seq += 1
                op_t0 = time.monotonic()
                try:
                    if seq % 3 == 1:
                        counter, what, sql, floor = needle_checks[seq % len(needle_checks)]
                    else:
                        counter, what, sql, floor = reader_checks[0 if seq % 3 == 0 else 1]
                    count = read_count(sql)
                    if count < floor and cluster_url:
                        # A reader pod may lag. The primary decides whether the rows are gone.
                        count = read_count(sql, primary=True)
                    if count < floor:
                        raise too_few(what, count, floor)
                    elapsed_ms = (time.monotonic() - op_t0) * 1000.0
                    with stats_lock:
                        counters[counter] += 1
                        read_lat_ms.append(elapsed_ms)
                except Exception as e:
                    with stats_lock:
                        errors.append(f"reader_{rid}: {e}")
                stop_event.wait(0.05)

        def maintenance_worker() -> None:
            interval = (
                maintenance_interval_secs
                if maintenance_interval_secs is not None
                else max(5.0, min(15.0, soak_secs / 3.0))
            )
            poll_step = min(0.25, max(0.01, interval / 2.0))
            next_run = time.monotonic() + interval
            while not stop_event.is_set():
                if time.monotonic() >= next_run:
                    try:
                        sql_query(
                            base_url,
                            "OPTIMIZE TABLE spans",
                            api_key=api_key,
                            timeout=GATE_F_MAINT_OP_TIMEOUT_SECS,
                        )
                        with stats_lock:
                            counters["optimize_ops"] += 1
                        if stop_event.is_set():
                            break
                        sql_query(
                            base_url,
                            "OPTIMIZE TABLE soak_events FINAL",
                            api_key=api_key,
                            timeout=GATE_F_MAINT_OP_TIMEOUT_SECS,
                        )
                        with stats_lock:
                            counters["optimize_ops"] += 1
                        if stop_event.is_set():
                            break
                        chk_s = sql_query(
                            base_url,
                            "CHECK TABLE spans",
                            api_key=api_key,
                            timeout=GATE_F_MAINT_OP_TIMEOUT_SECS,
                        )
                        verify_check_table_result("spans", chk_s, context="soak")
                        with stats_lock:
                            counters["check_table_ops"] += 1
                        if stop_event.is_set():
                            break
                        chk_e = sql_query(
                            base_url,
                            "CHECK TABLE soak_events",
                            api_key=api_key,
                            timeout=GATE_F_MAINT_OP_TIMEOUT_SECS,
                        )
                        verify_check_table_result("soak_events", chk_e, context="soak")
                        with stats_lock:
                            counters["check_table_ops"] += 1
                    except Exception as e:
                        with stats_lock:
                            errors.append(f"maintenance: {e}")
                    next_run = time.monotonic() + interval
                stop_event.wait(poll_step)

        def record_rss(target: str) -> None:
            mb = sample_current_rss_mb(target)
            if mb is not None:
                elapsed = round(time.monotonic() - soak_start_ref[0], 3)
                with stats_lock:
                    rss_samples_mb[target].append((elapsed, mb))

        def rss_sampler() -> None:
            while not stop_event.is_set():
                for target in rss_targets:
                    if stop_event.is_set():
                        break
                    record_rss(target)
                stop_event.wait(rss_sample_interval_secs)

        threads: List[threading.Thread] = []
        http_writer_count = max(1, writers - (1 if use_tcp_writer else 0))
        for w in range(http_writer_count):
            threads.append(
                threading.Thread(
                    target=http_writer_worker,
                    args=(w,),
                    name=f"http_writer_{w}",
                    daemon=True,
                )
            )
        if use_tcp_writer:
            threads.append(
                threading.Thread(
                    target=tcp_writer_worker,
                    args=(0,),
                    name="tcp_writer_0",
                    daemon=True,
                )
            )
        for r in range(max(1, readers)):
            threads.append(
                threading.Thread(
                    target=reader_worker,
                    args=(r,),
                    name=f"reader_{r}",
                    daemon=True,
                )
            )
        threads.append(
            threading.Thread(target=maintenance_worker, name="maintenance", daemon=True)
        )
        if rss_targets:
            threads.append(
                threading.Thread(target=rss_sampler, name="rss_sampler", daemon=True)
            )

        soak_start = time.monotonic()
        soak_start_ref[0] = soak_start
        for th in threads:
            th.start()
        time.sleep(soak_secs)
        stop_event.set()
        join_deadline = time.monotonic() + join_timeout_secs
        for th in threads:
            remaining = max(0.0, join_deadline - time.monotonic())
            th.join(timeout=remaining)
        actual_soak_secs = max(0.001, time.monotonic() - soak_start)
        hung_workers = [th.name for th in threads if th.is_alive()]

        # Final post-soak OPTIMIZE + CHECK TABLE (skip if workers are already hung)
        if not hung_workers:
            try:
                sql_query(
                    base_url,
                    "OPTIMIZE TABLE spans",
                    api_key=api_key,
                    timeout=GATE_F_MAINT_OP_TIMEOUT_SECS,
                )
                chk_final = sql_query(
                    base_url,
                    "CHECK TABLE spans",
                    api_key=api_key,
                    timeout=GATE_F_MAINT_OP_TIMEOUT_SECS,
                )
                verify_check_table_result("spans", chk_final, context="post-soak")
                with stats_lock:
                    counters["optimize_ops"] += 1
                    counters["check_table_ops"] += 1
            except Exception as e:
                with stats_lock:
                    errors.append(f"post-soak maintenance: {e}")

        # Compare what the server acknowledged with what it returns now. A worker that still runs could
        # change both numbers, and a write that timed out for the client may still be stored, so only
        # a lower count is a loss.
        final_counts: Dict[str, Optional[int]] = {
            "spans_counted": None, "search_text_hits": None, "soak_events_counted": None,
        }
        count_floors = {
            "spans_counted": counters["spans_written"], "search_text_hits": counters["spans_written"],
        }
        if not hung_workers:
            from_primary = bool(cluster_url)
            final_reads: Dict[str, Callable[[], int]] = {
                "spans_counted": lambda: read_count(
                    f"SELECT count() AS n FROM spans WHERE name LIKE 'soak_%_{run_tag}'", from_primary
                ),
                # Every span carries exactly one needle.
                "search_text_hits": lambda: sum(read_count(needle_sql(n), from_primary) for n in needles),
            }
            if not cluster_url:
                final_reads["soak_events_counted"] = lambda: read_count("SELECT count() AS n FROM soak_events")
                count_floors["soak_events_counted"] = 1 + counters["custom_rows_written"]
            try:
                for name, read in final_reads.items():
                    final_counts[name] = settled_count(read, count_floors[name])
            except Exception as e:
                with stats_lock:
                    errors.append(f"post-soak count: {e}")

        for target in rss_targets:
            record_rss(target)

        with stats_lock:
            counters_snap = dict(counters)
            errors_snap = list(errors)
            write_lat_snap = list(write_lat_ms)
            read_lat_snap = list(read_lat_ms)
            rss_samples_snap = {target: list(samples) for target, samples in rss_samples_mb.items()}

        total_writes = counters_snap["http_write_ops"] + counters_snap["tcp_write_ops"]
        total_reads = counters_snap["sql_read_ops"] + counters_snap["search_text_ops"]
        warmup_cutoff = soak_secs * 0.50
        rss_by_target = {
            target: summarize_rss(samples, warmup_cutoff, max_rss_growth_mb)
            for target, samples in rss_samples_snap.items()
        }
        # The top-level figures are those of the process that grew most.
        rss_worst = max(
            rss_by_target.values(),
            key=lambda r: float("-inf") if r["growth_mb"] is None else r["growth_mb"],
            default=summarize_rss([], warmup_cutoff, max_rss_growth_mb),
        )

        metrics.update(
            {
                "soak_duration_secs": round(actual_soak_secs, 2),
                "tcp_writer_enabled": use_tcp_writer,
                "tcp_writer_skipped": tcp_writer_skipped,
                "spans_written": counters_snap["spans_written"],
                "spans_per_sec": round(counters_snap["spans_written"] / actual_soak_secs, 2),
                "http_write_ops": counters_snap["http_write_ops"],
                "tcp_write_ops": counters_snap["tcp_write_ops"],
                "write_ops_per_sec": round(total_writes / actual_soak_secs, 2),
                "sql_read_ops": counters_snap["sql_read_ops"],
                "search_text_ops": counters_snap["search_text_ops"],
                "read_ops_per_sec": round(total_reads / actual_soak_secs, 2),
                "write_p50_ms": percentile(write_lat_snap, 50),
                "write_p99_ms": percentile(write_lat_snap, 99),
                "read_p50_ms": percentile(read_lat_snap, 50),
                "read_p99_ms": percentile(read_lat_snap, 99),
                "optimize_ops": counters_snap["optimize_ops"],
                "check_table_ops": counters_snap["check_table_ops"],
                **final_counts,
                "error_count": len(errors_snap),
                "hung_worker_count": len(hung_workers),
                "hung_workers": hung_workers,
                "rss_source": rss_source,
                "rss_cold_initial_mb": rss_worst["initial_mb"],
                "rss_midpoint_baseline_mb": rss_worst["baseline_mb"],
                "rss_peak_mb": rss_worst["peak_mb"],
                "rss_final_mb": rss_worst["final_mb"],
                "rss_steady_state_growth_mb": rss_worst["growth_mb"],
                "rss_max_allowed_growth_mb": max_rss_growth_mb,
                "rss_hard_ceiling_mb": rss_worst["ceiling_mb"],
                "rss_sample_count": min((r["sample_count"] for r in rss_by_target.values()), default=0),
                "rss_post_warmup_sample_count": min(
                    (r["post_warmup_sample_count"] for r in rss_by_target.values()), default=0
                ),
                "rss_targets": rss_by_target,
            }
        )

        failure_reasons: List[str] = []
        if hung_workers:
            failure_reasons.append(
                f"{len(hung_workers)} soak worker thread(s) still alive after "
                f"{join_timeout_secs:.1f}s join timeout: {hung_workers}"
            )
        if errors_snap:
            failure_reasons.append(
                f"{len(errors_snap)} soak errors (first 3): {errors_snap[:3]}"
            )
        if total_writes == 0:
            failure_reasons.append("Gate F soak executed 0 write operations")
        if total_reads == 0:
            failure_reasons.append("Gate F soak executed 0 read operations")
        for name, count in final_counts.items():
            if count is not None and count < count_floors[name]:
                failure_reasons.append(
                    f"Acknowledged rows are missing after the soak: {name}={count}, expected at least "
                    f"{count_floors[name]} (spans_written={counters_snap['spans_written']}, "
                    f"custom_rows_written={counters_snap['custom_rows_written']})"
                )
        for target, rss in rss_by_target.items():
            source_desc = f"--cluster-health-url ({target})" if cluster_url else "sample_rss_mb"
            if target in targets_without_gauge and not rss["sample_count"]:
                failure_reasons.append(
                    f"No RSS memory samples collected from {source_desc}: "
                    f"server exports no RSS gauge — memory check not run"
                )
            elif not rss["sample_count"]:
                failure_reasons.append(
                    f"No RSS memory samples collected during soak ({source_desc} returned no values); "
                    f"cannot verify RSS stability bound"
                )
            elif rss["growth_mb"] is None:
                failure_reasons.append(
                    f"Insufficient post-warmup RSS samples from {source_desc} "
                    f"({rss['post_warmup_sample_count']} collected after "
                    f"midpoint {warmup_cutoff:.2f}s; need at least 2 to measure steady-state growth)"
                )
            elif rss["growth_mb"] > max_rss_growth_mb or rss["peak_mb"] > rss["ceiling_mb"]:
                failure_reasons.append(
                    f"RSS stability bound exceeded by {source_desc}: steady_state_growth={rss['growth_mb']} MB "
                    f"(limit {max_rss_growth_mb} MB), peak={rss['peak_mb']} MB "
                    f"(ceiling {rss['ceiling_mb']:.1f} MB), midpoint_baseline={rss['baseline_mb']} MB, "
                    f"final={rss['final_mb']} MB"
                )
        if proc is not None and proc.poll() is not None:
            failure_reasons.append(
                f"Soak server process exited prematurely with code {proc.returncode}"
            )

        if failure_reasons:
            raise RuntimeError("; ".join(failure_reasons))

        details.append(
            f"{counters_snap['spans_written']} spans ({metrics['spans_per_sec']} spans/s), "
            f"{total_reads} reads ({metrics['read_ops_per_sec']} reads/s), 0 errors, "
            f"{final_counts['spans_counted']} spans counted after the soak"
        )
        details.append(
            f"Write P50/P99: {metrics['write_p50_ms']}/{metrics['write_p99_ms']} ms | "
            f"Read P50/P99: {metrics['read_p50_ms']}/{metrics['read_p99_ms']} ms"
        )
        if skip_rss_check:
            details.append("RSS not measured (--skip-rss-check)")
        for target, rss in rss_by_target.items():
            details.append(
                f"RSS ({target if cluster_url else rss_source}) midpoint-baseline={rss['baseline_mb']} MB, "
                f"peak={rss['peak_mb']} MB, final={rss['final_mb']} MB (steady-state "
                f"growth={rss['growth_mb']:+.2f} MB <= {max_rss_growth_mb} MB, "
                f"{rss['post_warmup_sample_count']} post-warmup samples)"
            )
        gate_f_title = (
            f"Sustained {soak_secs}s Concurrent Stress, Maintenance & RSS Stability Soak"
            + (" (HTTP only; Native TCP skipped)" if tcp_writer_skipped else "")
            + rss_title_suffix
        )
        return GateResult(
            gate="F",
            title=gate_f_title,
            passed=True,
            duration_secs=round(time.monotonic() - t0, 3),
            metrics=metrics,
            details=details,
        )
    except Exception as e:
        return GateResult(
            gate="F",
            title=f"Sustained {soak_secs}s Concurrent Stress & RSS Stability Soak{rss_title_suffix}",
            passed=False,
            duration_secs=round(time.monotonic() - t0, 3),
            metrics=metrics,
            details=details,
            error=str(e),
        )
    finally:
        if proc is not None:
            sandbox.stop_proc(proc)


# ── Gate G: Real FutureAGI Production Query Builders Live Verification (:9000) ─


GATE_G_DRIVER_SCRIPT = r"""
import json, sys
from clickhouse_driver import Client

host = sys.argv[1]
port = int(sys.argv[2])
project_id = sys.argv[3]
trace_id = sys.argv[4]
session_id = sys.argv[5]
item_hash_sys = sys.argv[6]
item_hash_usr = sys.argv[7]
run_lz4 = sys.argv[8] == "1"

modes = [("uncompressed", False)]
if run_lz4:
    modes.append(("lz4", "lz4"))

out = {}
for mode_name, comp in modes:
    c = Client(host=host, port=port, compression=comp, connect_timeout=10, send_receive_timeout=30)
    try:
        # 1. Spans query builder (filtered, sorted, paginated)
        spans_q = c.execute(
            f"SELECT trace_id, span_id, name, model, status, input_tokens, output_tokens, cost_usd "
            f"FROM spans WHERE project_id = '{project_id}' ORDER BY start_ns DESC LIMIT 50"
        )
        assert len(spans_q) >= 3, f"{mode_name} spans builder returned {len(spans_q)} rows"

        # 2. Traces query builder (trace rollup + built-in traces summary)
        traces_q = c.execute(
            f"SELECT trace_id, count() AS span_cnt, sum(total_tokens) AS toks, sum(cost_usd) AS cost "
            f"FROM spans WHERE project_id = '{project_id}' GROUP BY trace_id ORDER BY span_cnt DESC LIMIT 20"
        )
        assert len(traces_q) >= 1 and int(traces_q[0][1]) >= 3, f"{mode_name} traces builder mismatch: {traces_q}"
        traces_view_q = c.execute(f"SELECT trace_id, span_count FROM traces WHERE trace_id = '{trace_id}'")
        assert len(traces_view_q) == 1, f"{mode_name} traces view mismatch: {traces_view_q}"

        # 3. Sessions query builder (trace_sessions + spans_per_session MV rollup)
        sess_q = c.execute(
            f"SELECT trace_session_id, external_session_id FROM trace_sessions FINAL "
            f"WHERE project_id = '{project_id}' AND trace_session_id = '{session_id}'"
        )
        assert len(sess_q) == 1 and sess_q[0][1] == "ext-gate-g-session", f"{mode_name} sessions builder mismatch: {sess_q}"
        sps_q = c.execute(
            f"SELECT trace_session_id, countMerge(span_count) AS cnt, sumMerge(total_tokens_sum) AS toks "
            f"FROM spans_per_session WHERE project_id = '{project_id}' GROUP BY trace_session_id"
        )
        assert len(sps_q) >= 1 and int(sps_q[0][1]) >= 1, f"{mode_name} spans_per_session rollup mismatch: {sps_q}"

        # 4. Users query builder
        users_q = c.execute(
            f"SELECT user_id, count() AS span_cnt, sum(total_tokens) AS toks, sum(cost_usd) AS cost "
            f"FROM spans WHERE project_id = '{project_id}' GROUP BY user_id ORDER BY span_cnt DESC LIMIT 20"
        )
        assert len(users_q) >= 1 and users_q[0][0] == "gate-g-user-1", f"{mode_name} users builder mismatch: {users_q}"

        # 5. Dashboards query builder (model breakdown + avg/quantile latency + cost)
        dash_q = c.execute(
            f"SELECT model, count() AS reqs, avg(duration_ms) AS avg_ms, quantile(0.95)(duration_ms) AS p95_ms, "
            f"sum(cost_usd) AS total_cost "
            f"FROM spans WHERE project_id = '{project_id}' GROUP BY model ORDER BY reqs DESC"
        )
        assert len(dash_q) >= 1 and int(dash_q[0][1]) >= 1, f"{mode_name} dashboards builder mismatch: {dash_q}"

        # 6. Evals query builder (scores aggregation)
        evals_q = c.execute(
            f"SELECT name, count() AS eval_cnt, avg(value_num) AS avg_score "
            f"FROM scores WHERE trace_id = '{trace_id}' GROUP BY name ORDER BY name ASC"
        )
        assert len(evals_q) >= 1 and evals_q[0][0] == "groundedness", f"{mode_name} evals builder mismatch: {evals_q}"

        # 7. Voice calls query builder (voice_sessions + voice_turns; canonical 32-hex trace_id)
        trace_id_hex = trace_id.replace("-", "")
        voice_sess_q = c.execute(
            f"SELECT session_id, duration_ms, mos_score FROM voice_sessions WHERE trace_id = '{trace_id_hex}'"
        )
        assert len(voice_sess_q) >= 1 and int(voice_sess_q[0][1]) >= 1000, (
            f"{mode_name} voice_sessions builder mismatch: {voice_sess_q}"
        )
        voice_turns_q = c.execute(
            f"SELECT session_id, count() AS turns, avg(v2v_latency_ms) AS avg_v2v "
            f"FROM voice_turns WHERE trace_id = '{trace_id_hex}' GROUP BY session_id"
        )
        assert len(voice_turns_q) >= 1 and int(voice_turns_q[0][1]) >= 2 and float(voice_turns_q[0][2]) > 0.0, (
            f"{mode_name} voice_turns builder mismatch: {voice_turns_q}"
        )

        # 8. Agent graphs query builder (parent->child span topology)
        graph_q = c.execute(
            f"SELECT span_id, parent_span_id, name, kind, cost_usd "
            f"FROM spans WHERE project_id = '{project_id}' AND trace_id = '{trace_id}' ORDER BY start_ns ASC"
        )
        assert len(graph_q) >= 3, f"{mode_name} agent graph builder mismatch: {graph_q}"

        # 9. Property catalog query builder (attribute_catalog + system.columns)
        prop_q = c.execute(
            "SELECT name, type FROM system.columns WHERE table = 'spans' ORDER BY name ASC"
        )
        assert len(prop_q) >= 10, f"{mode_name} property catalog mismatch: {len(prop_q)}"
        attr_q = c.execute("SELECT key FROM attribute_catalog LIMIT 50")
        assert attr_q is not None, f"{mode_name} attribute_catalog query failed"

        # 10. Trajectory hydration query builder (content-addressed trajectory_items lookup)
        traj_q = c.execute(
            f"SELECT item_hash, item_type, role, content FROM trajectory_items FINAL "
            f"WHERE project_id = '{project_id}' AND scope_id = '{session_id}' "
            f"AND item_hash IN ('{item_hash_sys}', '{item_hash_usr}') ORDER BY item_hash ASC"
        )
        assert len(traj_q) == 2, f"{mode_name} trajectory hydration mismatch: {traj_q}"

        out[mode_name] = {
            "spans_rows": len(spans_q),
            "traces_rows": len(traces_q),
            "sessions_rows": len(sess_q),
            "users_rows": len(users_q),
            "dashboard_models": len(dash_q),
            "evals_rows": len(evals_q),
            "voice_turns_rows": len(voice_turns_q),
            "agent_graph_nodes": len(graph_q),
            "property_catalog_cols": len(prop_q),
            "trajectory_items_hydrated": len(traj_q),
        }
    finally:
        c.disconnect()

print(json.dumps(out))
"""


def run_gate_g(
    sandbox: SandboxManager,
    bin_path: Path,
    migrations_dir: Path,
) -> GateResult:
    t0 = time.monotonic()
    details: List[str] = []
    metrics: Dict[str, Any] = {}
    proc: Optional[subprocess.Popen[bytes]] = None
    try:
        discover_sql_migrations(migrations_dir)
        http_port, tcp_port = pick_free_ports(2)
        data_dir = sandbox.subdir("gate_g_data")
        base_url = f"http://127.0.0.1:{http_port}"

        proc, log_path = sandbox.spawn(
            "gate_g_server",
            [
                str(bin_path),
                "serve",
                "--data",
                str(data_dir),
                "--node-id",
                "sandbox-gate-g",
                "--bind",
                f"127.0.0.1:{http_port}",
                "--clickhouse-tcp-port",
                str(tcp_port),
                "--workers",
                "4",
                "--drain-secs",
                "0",
                "--scrub-interval-secs",
                "0",
            ],
        )
        wait_for_health(base_url, timeout_secs=20.0, proc=proc, log_path=log_path)
        wait_for_tcp_port("127.0.0.1", tcp_port, timeout_secs=15.0)

        up_res = run_cli(
            bin_path, ["migrate", "up", "--dir", str(migrations_dir), "--url", base_url]
        )
        if up_res.returncode != 0:
            raise RuntimeError(f"Gate G migrate up failed: {up_res.stderr or up_res.stdout}")

        project_id = str(uuid.uuid4())
        trace_id = str(uuid.uuid4())
        session_id = str(uuid.uuid4())
        root_span_id = uuid.uuid4().hex[:16]
        llm_span_id = uuid.uuid4().hex[:16]
        tool_span_id = uuid.uuid4().hex[:16]
        now_ns = time.time_ns()

        # Seed realistic multi-step agent graph spans (root -> llm -> tool)
        spans_batch = [
            {
                **make_span_dict(
                    "agent_orchestrator",
                    trace_id=trace_id,
                    span_id=root_span_id,
                    model="gpt-4o",
                    user_id="gate-g-user-1",
                    session_id=session_id,
                    project_id=project_id,
                    input_tokens=300,
                    output_tokens=120,
                    cost_usd=0.006,
                    start_ns=now_ns,
                    extra_attrs={"environment": "prod", "agent_role": "planner"},
                ),
                "kind": "agent",
            },
            {
                **make_span_dict(
                    "llm_reasoning_step",
                    trace_id=trace_id,
                    span_id=llm_span_id,
                    model="claude-3-7-sonnet",
                    user_id="gate-g-user-1",
                    session_id=session_id,
                    project_id=project_id,
                    input_tokens=500,
                    output_tokens=200,
                    cost_usd=0.012,
                    start_ns=now_ns + 10_000_000,
                    extra_attrs={"environment": "prod", "prompt_template": "rag_v2"},
                ),
                "parent_span_id": root_span_id,
                "kind": "llm",
            },
            {
                **make_span_dict(
                    "tool_sql_lookup",
                    trace_id=trace_id,
                    span_id=tool_span_id,
                    model="gpt-4o",
                    user_id="gate-g-user-1",
                    session_id=session_id,
                    project_id=project_id,
                    input_tokens=80,
                    output_tokens=40,
                    cost_usd=0.001,
                    start_ns=now_ns + 25_000_000,
                    extra_attrs={"environment": "prod", "tool_name": "sql_lookup"},
                ),
                "parent_span_id": root_span_id,
                "kind": "tool",
            },
        ]
        st_sp, _, raw_sp = http_json(base_url, "POST", "/api/v1/spans/batch", spans_batch)
        if st_sp not in (200, 201, 202):
            raise RuntimeError(f"Gate G spans ingest failed ({st_sp}): {raw_sp}")

        # Seed session + eval score + voice session/turns + trajectory_items
        sql_query(
            base_url,
            f"INSERT INTO trace_sessions (project_id, trace_session_id, external_session_id, first_seen, is_deleted) "
            f"VALUES ('{project_id}', '{session_id}', 'ext-gate-g-session', {now_ns}, 0)",
        )
        st_sc, _, raw_sc = http_json(
            base_url,
            "POST",
            "/api/v1/scores",
            {
                "trace_id": trace_id,
                "span_id": llm_span_id,
                "name": "groundedness",
                "value": 0.96,
                "comment": "Gate G groundedness eval",
            },
        )
        if st_sc not in (200, 201, 202):
            raise RuntimeError(f"Gate G score ingest failed ({st_sc}): {raw_sc}")

        voice_sess_id = f"vs-{uuid.uuid4().hex[:12]}"
        st_vs, _, raw_vs = http_json(
            base_url,
            "POST",
            "/api/v1/voice/sessions",
            {
                "session_id": voice_sess_id,
                "trace_id": trace_id,
                "user_id": "gate-g-user-1",
                "start_ns": now_ns,
                "end_ns": now_ns + 4_500_000_000,
                "duration_ms": 4500,
                "mos_score": 4.35,
            },
        )
        if st_vs not in (200, 201, 202):
            raise RuntimeError(f"Gate G voice session ingest failed ({st_vs}): {raw_vs}")

        for idx, (spk, txt, lat) in enumerate(
            [("user", "What is my order status?", 240.0), ("agent", "Your order ships today.", 331.0)]
        ):
            turn_start = now_ns + idx * 1_000_000_000
            st_vt, _, raw_vt = http_json(
                base_url,
                "POST",
                "/api/v1/voice/turns",
                {
                    "turn_id": f"vt-{idx}-{uuid.uuid4().hex[:8]}",
                    "session_id": voice_sess_id,
                    "trace_id": trace_id,
                    "user_id": "gate-g-user-1",
                    "turn_index": idx,
                    "speaker": spk,
                    "spoken_text": txt,
                    "v2v_latency_ms": lat,
                    "duration_ms": 850.0,
                    "speech_start_ns": turn_start,
                    "speech_end_ns": turn_start + 850_000_000,
                },
            )
            if st_vt not in (200, 201, 202):
                raise RuntimeError(f"Gate G voice turn ingest failed ({st_vt}): {raw_vt}")

        item_hash_sys = "aaaa1111bbbb2222cccc3333dddd4444"
        item_hash_usr = "eeee5555ffff66660000777788889999"
        sql_query(
            base_url,
            f"INSERT INTO trajectory_items (project_id, scope_id, item_hash, item_type, role, content) VALUES "
            f"('{project_id}', '{session_id}', '{item_hash_sys}', 'message', 'system', 'You are a helpful AI planner.'), "
            f"('{project_id}', '{session_id}', '{item_hash_usr}', 'message', 'user', 'Check order #42.')",
        )

        has_driver, has_lz4 = check_clickhouse_driver_available()
        driver_script_path = sandbox.subdir("scripts") / "gate_g_driver.py"
        driver_script_path.write_text(GATE_G_DRIVER_SCRIPT, encoding="utf-8")

        base_driver_args = [
            "127.0.0.1",
            str(tcp_port),
            project_id,
            trace_id,
            session_id,
            item_hash_sys,
            item_hash_usr,
        ]
        if has_driver and has_lz4:
            run_lz4_flag = "1"
            cmd = [sys.executable, str(driver_script_path), *base_driver_args, run_lz4_flag]
            metrics["driver_runner"] = "current_python"
        elif shutil.which("uv"):
            run_lz4_flag = "1"
            cmd = [
                "uv",
                "run",
                "--quiet",
                "--with",
                "clickhouse-driver[lz4]",
                "python3",
                str(driver_script_path),
                *base_driver_args,
                run_lz4_flag,
            ]
            metrics["driver_runner"] = "uv_with_clickhouse_driver_lz4"
        elif has_driver:
            run_lz4_flag = "0"
            cmd = [sys.executable, str(driver_script_path), *base_driver_args, run_lz4_flag]
            metrics["driver_runner"] = "current_python_no_lz4"
        else:
            raise RuntimeError(
                "Neither `clickhouse-driver` nor `uv` is available to run Gate G Native TCP query builders"
            )

        res = subprocess.run(cmd, capture_output=True, text=True, timeout=120.0)
        if res.returncode != 0:
            raise RuntimeError(
                f"Gate G query builder suite failed (rc={res.returncode}):\n"
                f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
            )
        parsed = json.loads(res.stdout.strip().splitlines()[-1])
        metrics["query_builder_results"] = parsed
        lz4_tested = bool(parsed.get("lz4"))
        metrics["lz4_tested"] = lz4_tested
        metrics["query_builder_domains_verified"] = 10
        mode_desc = "uncompressed + LZ4" if lz4_tested else "uncompressed only (lz4 unavailable)"
        title_suffix = " (Uncompressed + LZ4)" if lz4_tested else " (Uncompressed only — LZ4 unavailable)"
        details.append(
            f"Verified all 10 FutureAGI production query builder domains over Native TCP :9000 ({mode_desc}) "
            "(spans, traces, sessions, users, dashboards, evals, voice calls, agent graphs, "
            "property catalog, trajectory hydration)"
        )
        return GateResult(
            gate="G",
            title=f"Real FutureAGI Production Query Builders Live Verification over Native TCP (:9000){title_suffix}",
            passed=True,
            duration_secs=round(time.monotonic() - t0, 3),
            metrics=metrics,
            details=details,
        )
    except Exception as e:
        return GateResult(
            gate="G",
            title="Real FutureAGI Production Query Builders Live Verification over Native TCP (:9000)",
            passed=False,
            duration_secs=round(time.monotonic() - t0, 3),
            metrics=metrics,
            details=details,
            error=str(e),
        )
    finally:
        if proc is not None:
            sandbox.stop_proc(proc)


# ── Report Writer ─────────────────────────────────────────────────────────────


def render_markdown_report(report: Dict[str, Any]) -> str:
    lines: List[str] = [
        "# TrajectDB Live Isolated Sandbox Validation Report",
        "",
        f"- **Generated (UTC):** `{report['timestamp_utc']}`",
        f"- **Binary:** `{report['binary']}` (`{report['binary_version']}`)",
        f"- **Migrations Dir:** `{report['migrations_dir']}`",
        f"- **Overall Verdict:** **{'PASS' if report['all_passed'] else 'FAIL'}** "
        f"({report['passed_gates']}/{report['total_gates']} gates passed in {report['total_duration_secs']}s)",
        "",
        "## Gate Summary",
        "",
        "| Gate | Scope | Status | Duration | Key Highlights |",
        "|---|---|---|---|---|",
    ]
    for g in report["gates"]:
        status = "PASS" if g["passed"] else "FAIL"
        summary = "; ".join(g["details"][:2]) if g["details"] else (g["error"] or "")
        summary = summary.replace("|", "\\|").replace("\n", " ")
        lines.append(
            f"| **Gate {g['gate']}** | {g['title']} | **{status}** | {g['duration_secs']}s | {summary} |"
        )

    lines.append("")
    lines.append("## Detailed Gate Metrics")
    lines.append("")
    for g in report["gates"]:
        lines.append(f"### Gate {g['gate']} — {g['title']} ({'PASS' if g['passed'] else 'FAIL'})")
        if g["error"]:
            lines.append(f"- **Error:** `{g['error']}`")
        for d in g["details"]:
            lines.append(f"- {d}")
        lines.append("")
        lines.append("```json")
        lines.append(json.dumps(g["metrics"], indent=2, sort_keys=True))
        lines.append("```")
        lines.append("")
    return "\n".join(lines)


def write_reports(report_base: Optional[str], report: Dict[str, Any]) -> Tuple[Optional[Path], Optional[Path]]:
    if not report_base:
        return None, None
    base = Path(report_base)
    if base.suffix == ".json":
        json_path = base
        md_path = base.with_suffix(".md")
    elif base.suffix == ".md":
        md_path = base
        json_path = base.with_suffix(".json")
    else:
        json_path = Path(f"{report_base}.json")
        md_path = Path(f"{report_base}.md")

    json_path.parent.mkdir(parents=True, exist_ok=True)
    md_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    md_path.write_text(render_markdown_report(report) + "\n", encoding="utf-8")
    return json_path, md_path


# ── Main Entrypoint ───────────────────────────────────────────────────────────


def resolve_binary(bin_arg: Optional[str]) -> Path:
    if bin_arg is not None:
        if not bin_arg.strip():
            raise FileNotFoundError("--bin is empty; pass a path or leave the flag out")
        explicit = Path(bin_arg).expanduser()
        if not explicit.exists():
            raise FileNotFoundError(f"Explicit --bin path does not exist: {explicit}")
        if not explicit.is_file():
            raise FileNotFoundError(f"Explicit --bin path is not a regular file: {explicit}")
        if not os.access(explicit, os.X_OK):
            raise PermissionError(f"Explicit --bin path is not executable: {explicit}")
        return explicit.resolve()
    repo_root = Path(__file__).resolve().parents[2]
    candidates: List[Path] = [
        repo_root / "target" / "release" / "trajectdb",
        Path("./target/release/trajectdb"),
    ]
    which_tdb = shutil.which("trajectdb")
    if which_tdb:
        candidates.append(Path(which_tdb))
    for c in candidates:
        if c.is_file() and os.access(c, os.X_OK):
            return c.resolve()
    raise FileNotFoundError(
        "Could not locate executable `trajectdb` binary. Build with `cargo build --locked --release` "
        "or pass `--bin /path/to/trajectdb`."
    )


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="TrajectDB Automated Live Isolated Local Sandbox Validation Harness (Gates A-G)"
    )
    parser.add_argument("--bin", dest="bin_path", default=None, help="Path to trajectdb binary")
    parser.add_argument(
        "--migrations-dir",
        default=None,
        help="Path to ClickHouse .sql migrations directory (defaults to local 28-file suite if present, else built-in sample)",
    )
    parser.add_argument(
        "--report",
        default=None,
        help="Output base path for JSON + Markdown report (e.g. /tmp/sandbox-report -> .json + .md)",
    )
    parser.add_argument(
        "--gates",
        default=None,
        help="Comma-separated gates to execute (default: A,B,C,D,E,F,G; F in --cluster-url mode)",
    )
    parser.add_argument(
        "--soak-secs",
        type=int,
        default=60,
        help="Duration of Gate F soak in seconds (default: 60; minimum 6 to collect >=2 post-warmup RSS samples)",
    )
    parser.add_argument("--soak-writers", type=int, default=4, help="Concurrent writers in Gate F (default: 4)")
    parser.add_argument("--soak-readers", type=int, default=4, help="Concurrent readers in Gate F (default: 4)")
    parser.add_argument(
        "--max-rss-growth-mb",
        type=float,
        default=256.0,
        help="Max allowed post-warmup RSS growth in MB during Gate F (default: 256.0)",
    )
    parser.add_argument(
        "--skip-native-tcp",
        action="store_true",
        help="Explicitly allow skipping Native TCP verification in Gates C and F when clickhouse-driver/uv are unavailable",
    )
    parser.add_argument(
        "--cluster-url",
        default=None,
        help="Optional live sandbox cluster HTTP(S) URL (runs Gate F soak directly against cluster)",
    )
    parser.add_argument(
        "--cluster-health-url",
        default=None,
        help="Comma-separated health/metrics URLs, one per server process (required in --cluster-url mode unless "
        "--skip-rss-check is set; polled unauthenticated on /metrics for process RSS)",
    )
    parser.add_argument(
        "--skip-rss-check",
        action="store_true",
        help="With --cluster-url only: run Gate F without the memory check, for servers that export no RSS gauge",
    )
    parser.add_argument(
        "--api-key",
        default=os.environ.get("TRAJECTDB_API_KEY"),
        help="Optional API key for cluster soak mode (or set TRAJECTDB_API_KEY env var)",
    )
    parser.add_argument("--keep-temp", action="store_true", help="Keep temporary sandbox directory for debugging")
    args = parser.parse_args(argv)

    try:
        if args.skip_rss_check and not args.cluster_url:
            raise ValueError("--skip-rss-check requires --cluster-url")
        if args.cluster_url:
            if args.gates is None:
                selected_gates = ["F"]
            else:
                selected_gates = parse_selected_gates(args.gates)
                if selected_gates != ["F"]:
                    raise ValueError(
                        f"--cluster-url only supports Gate F; refusing --gates={args.gates!r}"
                    )
        else:
            gates_raw = "A,B,C,D,E,F,G" if args.gates is None else args.gates
            selected_gates = parse_selected_gates(gates_raw)
    except ValueError as e:
        print(f"[sandbox] ERROR: {e}", file=sys.stderr, flush=True)
        return 2

    sandbox = SandboxManager(keep_temp=args.keep_temp)
    atexit.register(sandbox.cleanup)

    def _handle_sig(signum: int, _frame: Any) -> None:
        signal.signal(signal.SIGINT, signal.SIG_DFL)
        signal.signal(signal.SIGTERM, signal.SIG_DFL)
        sandbox.cleanup(from_signal=True)
        sys.exit(128 + signum)

    signal.signal(signal.SIGINT, _handle_sig)
    signal.signal(signal.SIGTERM, _handle_sig)

    suite_t0 = time.monotonic()
    try:
        bin_path = resolve_binary(args.bin_path) if not args.cluster_url else Path(args.bin_path or "/usr/local/bin/trajectdb")
        bin_version = "cluster-mode"
        if not args.cluster_url:
            ver_res = run_cli(bin_path, ["--version"], timeout=10.0)
            bin_version = (ver_res.stdout or ver_res.stderr).strip() or "unknown"

        migrations_dir, used_builtin = resolve_migrations_dir(sandbox, args.migrations_dir)

        print(
            f"[sandbox] Starting isolated validation | binary={bin_path} ({bin_version}) | "
            f"gates={','.join(selected_gates)} | migrations={migrations_dir}",
            flush=True,
        )

        gate_results: List[GateResult] = []
        runners: Dict[str, Callable[[], GateResult]] = {
            "A": lambda: run_gate_a(sandbox, bin_path, migrations_dir, used_builtin),
            "B": lambda: run_gate_b(sandbox, bin_path, migrations_dir),
            "C": lambda: run_gate_c(sandbox, bin_path, skip_native_tcp=args.skip_native_tcp),
            "D": lambda: run_gate_d(sandbox, bin_path),
            "E": lambda: run_gate_e(sandbox, bin_path, migrations_dir),
            "F": lambda: run_gate_f(
                sandbox,
                bin_path,
                soak_secs=args.soak_secs,
                writers=args.soak_writers,
                readers=args.soak_readers,
                max_rss_growth_mb=args.max_rss_growth_mb,
                cluster_url=args.cluster_url,
                api_key=args.api_key,
                cluster_health_url=args.cluster_health_url,
                skip_native_tcp=args.skip_native_tcp,
                skip_rss_check=args.skip_rss_check,
            ),
            "G": lambda: run_gate_g(sandbox, bin_path, migrations_dir),
        }

        for gate_id in selected_gates:
            if gate_id not in runners:
                raise ValueError(f"Unknown gate '{gate_id}' (expected A..G)")
            print(f"[sandbox] >>> Running Gate {gate_id} ...", flush=True)
            res = runners[gate_id]()
            gate_results.append(res)
            status_str = "PASS" if res.passed else "FAIL"
            print(
                f"[sandbox] <<< Gate {gate_id} {status_str} ({res.duration_secs}s): "
                f"{res.error if res.error else '; '.join(res.details[:2])}",
                flush=True,
            )

        all_passed = evaluate_suite_passed(gate_results)
        report: Dict[str, Any] = {
            "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "binary": str(bin_path),
            "binary_version": bin_version,
            "migrations_dir": str(migrations_dir),
            "used_builtin_migrations": used_builtin,
            "total_gates": len(gate_results),
            "passed_gates": sum(1 for g in gate_results if g.passed),
            "all_passed": all_passed,
            "total_duration_secs": round(time.monotonic() - suite_t0, 3),
            "gates": [
                {
                    "gate": g.gate,
                    "title": g.title,
                    "passed": g.passed,
                    "duration_secs": g.duration_secs,
                    "metrics": g.metrics,
                    "details": g.details,
                    "error": g.error,
                }
                for g in gate_results
            ],
        }

        report_target = args.report
        if not report_target:
            report_target = str(
                Path(tempfile.gettempdir())
                / f"trajectdb-sandbox-report-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{os.getpid()}"
            )
        json_path, md_path = write_reports(report_target, report)
        print("\n" + render_markdown_report(report), flush=True)
        if json_path and md_path:
            print(f"[sandbox] Wrote JSON report: {json_path}", flush=True)
            print(f"[sandbox] Wrote Markdown report: {md_path}", flush=True)

        return 0 if all_passed else 1
    finally:
        sandbox.cleanup()


if __name__ == "__main__":
    sys.exit(main())
