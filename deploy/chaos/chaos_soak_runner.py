#!/usr/bin/env python3
"""
TrajectDB v0.7 — Multi-Node WAL-Recovery Chaos & 72h Cloud Soak Harness
=======================================================================
Spawns a live multi-shard TrajectDB cluster (Coordinator + N shard OS processes)
backed by real Group-Commit WAL + columnar `.tseg` flush + compaction + object store.

Concurrently runs:
  1. Multi-threaded Writers tracking EVERY HTTP-200/201 acknowledged `(span_id, trace_id)`
     in an external durable SQLite write oracle (O(1) RAM even over 72-hour EKS/GKE soaks).
  2. Multi-threaded Analytical SQL Readers executing representative analytical SQL queries
     (`spans` aggregations + P50/P95/P99, `traces` & `users` & `conversations` rollups,
     `DATE_TRUNC` time buckets, nested JSON attribute filters).
  3. Periodic `FLUSH` + `COMPACT` driver forcing continuous `.tseg` creation & compaction.
  4. Chaos Monkey sending `SIGKILL` (`kill -9`) to live, unreplicated shards during ingest,
     shortly after a compaction request (any overlap is timing dependent), restarting them
     from disk, and timing WAL + `.tseg` recovery.
  5. RSS memory telemetry sampler + optional Prometheus `/metrics` exporter for 72h K8s runs.

Post-soak Durability & Integrity Assertions:
  - ZERO lost acknowledged writes (external oracle vs queried `span_id` & `trace_id` across all shards)
  - ZERO bit-rot or structural corruptions (`VERIFY INTEGRITY` on every shard)
  - Bounded RSS memory growth across the soak duration
  - Structured JSON soak report written to `--report-path`

Usage:
  # Fast 30s local run (no CI workflow runs this harness):
  python3 deploy/chaos/chaos_soak_runner.py --duration-secs 30 --shards 3 --kill-interval-secs 10

  # Full 72-hour EKS/GKE cloud soak:
  python3 deploy/chaos/chaos_soak_runner.py --duration-secs 259200 --shards 3 --kill-interval-secs 300 \
      --binary /usr/local/bin/trajectdb --object-store s3://my-bucket/chaos-72h \
      --report-path /artifacts/soak-72h-report.json --metrics-port 9108
"""

from __future__ import annotations

import argparse
import datetime as dt
import http.client
import http.server
import json
import os
import platform
import random
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def default_binary_path() -> str:
    root = Path(__file__).resolve().parents[2]
    candidates = [
        root / "target" / "release" / "trajectdb",
        root / "target" / "debug" / "trajectdb",
        Path("/usr/local/bin/trajectdb"),
    ]
    for cand in candidates:
        if cand.exists() and os.access(cand, os.X_OK):
            return str(cand)
    return str(candidates[0])


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def http_json(
    port: int,
    method: str,
    path: str,
    body: Any = None,
    headers: dict[str, str] | None = None,
    timeout: float = 20.0,
) -> tuple[int, bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    req_headers = {"Content-Type": "application/json"}
    if headers:
        req_headers.update(headers)
    payload: bytes | None = None
    if body is not None:
        payload = (
            bytes(body)
            if isinstance(body, (bytes, bytearray))
            else json.dumps(body).encode("utf-8")
        )
    try:
        conn.request(method, path, body=payload, headers=req_headers)
        resp = conn.getresponse()
        data = resp.read()
        return resp.status, data
    finally:
        conn.close()


def wait_healthz(port: int, timeout: float = 30.0) -> None:
    deadline = time.monotonic() + timeout
    last_err = "timeout"
    while time.monotonic() < deadline:
        try:
            st, _ = http_json(port, "GET", "/healthz", timeout=2.0)
            if st == 200:
                return
            last_err = f"HTTP {st}"
        except Exception as exc:
            last_err = str(exc)
        time.sleep(0.05)
    raise RuntimeError(f"node on 127.0.0.1:{port} did not become healthy within {timeout}s ({last_err})")


def process_rss_mb(pid: int) -> float:
    # Fast Linux /proc read first (preferred on EKS/GKE), fallback to POSIX ps (macOS/BSD).
    proc_status = Path(f"/proc/{pid}/status")
    if proc_status.exists():
        try:
            for line in proc_status.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.startswith("VmRSS:"):
                    parts = line.split()
                    if len(parts) >= 2:
                        return int(parts[1]) / 1024.0
        except Exception:
            pass
    try:
        out = subprocess.check_output(
            ["ps", "-o", "rss=", "-p", str(pid)],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        if out:
            return int(out) / 1024.0
    except Exception:
        pass
    return 0.0


def percentile(values: list[float], q: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round((len(ordered) - 1) * q))))
    return round(ordered[idx], 3)


def stop_proc(proc: subprocess.Popen | None) -> None:
    if proc is None:
        return
    if proc.poll() is None:
        try:
            proc.terminate()
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        except Exception:
            pass


class ExternalWriteOracle:
    """Durable SQLite-backed write oracle for 0-OOM tracking up to 72h soaks."""

    def __init__(self, db_path: Path):
        self.db_path = db_path
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS acked_spans ("
            "span_id TEXT PRIMARY KEY, trace_id TEXT NOT NULL)"
        )
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS observed_spans ("
            "span_id TEXT NOT NULL, trace_id TEXT NOT NULL, PRIMARY KEY (span_id, trace_id))"
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_acked_trace ON acked_spans(trace_id)"
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_obs_trace ON observed_spans(trace_id)"
        )
        self._conn.commit()
        self.acked_spans_count = 0
        self.acked_batches_count = 0

    def record_acked_batch(self, pairs: list[tuple[str, str]]) -> None:
        with self._lock:
            self._conn.executemany(
                "INSERT OR IGNORE INTO acked_spans(span_id, trace_id) VALUES (?, ?)",
                pairs,
            )
            self._conn.commit()
            self.acked_spans_count += len(pairs)
            self.acked_batches_count += 1

    def record_observed_spans(self, pairs: list[tuple[str, str]]) -> None:
        with self._lock:
            self._conn.executemany(
                "INSERT OR IGNORE INTO observed_spans(span_id, trace_id) VALUES (?, ?)",
                pairs,
            )
            self._conn.commit()

    def audit_zero_loss(self) -> dict[str, Any]:
        with self._lock:
            cur = self._conn.cursor()
            total_acked_spans = cur.execute("SELECT COUNT(*) FROM acked_spans").fetchone()[0]
            total_acked_traces = cur.execute(
                "SELECT COUNT(DISTINCT trace_id) FROM acked_spans"
            ).fetchone()[0]
            total_observed_spans = cur.execute("SELECT COUNT(*) FROM observed_spans").fetchone()[0]
            total_observed_traces = cur.execute(
                "SELECT COUNT(DISTINCT trace_id) FROM observed_spans"
            ).fetchone()[0]

            lost_spans = cur.execute(
                "SELECT COUNT(*) FROM acked_spans a "
                "LEFT JOIN observed_spans o ON a.span_id = o.span_id AND a.trace_id = o.trace_id "
                "WHERE o.span_id IS NULL"
            ).fetchone()[0]
            wrong_trace_spans = cur.execute(
                "SELECT COUNT(DISTINCT a.span_id) FROM acked_spans a "
                "JOIN observed_spans o ON a.span_id = o.span_id AND a.trace_id != o.trace_id"
            ).fetchone()[0]
            lost_traces = cur.execute(
                "SELECT COUNT(DISTINCT a.trace_id) FROM acked_spans a "
                "WHERE NOT EXISTS (SELECT 1 FROM observed_spans o WHERE o.trace_id = a.trace_id)"
            ).fetchone()[0]
            sample_lost_span_ids = [
                r[0]
                for r in cur.execute(
                    "SELECT a.span_id FROM acked_spans a "
                    "LEFT JOIN observed_spans o ON a.span_id = o.span_id AND a.trace_id = o.trace_id "
                    "WHERE o.span_id IS NULL LIMIT 20"
                ).fetchall()
            ]
            return {
                "acked_spans": int(total_acked_spans),
                "acked_traces": int(total_acked_traces),
                "observed_spans": int(total_observed_spans),
                "observed_traces": int(total_observed_traces),
                "lost_acknowledged_spans": int(lost_spans),
                "wrong_trace_spans": int(wrong_trace_spans),
                "lost_acknowledged_traces": int(lost_traces),
                "sample_lost_span_ids": sample_lost_span_ids,
            }

    def close(self) -> None:
        with self._lock:
            self._conn.close()


def start_prometheus_exporter(port: int, metrics_fn) -> http.server.ThreadingHTTPServer:
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path.split("?")[0] == "/metrics":
                body = metrics_fn().encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; version=0.0.4")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path.split("?")[0] in ("/healthz", "/readyz"):
                body = b'{"status":"ok","role":"chaos-soak-runner"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, format, *args):
            return

    server = http.server.ThreadingHTTPServer(("0.0.0.0", port), Handler)
    t = threading.Thread(target=server.serve_forever, daemon=True, name="soak-prom-metrics")
    t.start()
    return server


def extract_rows_as_dicts(raw_json: bytes) -> list[dict[str, Any]]:
    doc = json.loads(raw_json.decode("utf-8"))
    cols = doc.get("columns", [])
    rows = doc.get("rows", [])
    out: list[dict[str, Any]] = []
    for r in rows:
        if isinstance(r, dict):
            out.append(r)
        elif isinstance(r, list):
            out.append({cols[i] if i < len(cols) else f"c{i}": v for i, v in enumerate(r)})
    return out


def query_shard_verify_integrity(port: int, shard_idx: int) -> dict[str, Any]:
    st, raw = http_json(port, "POST", "/api/v1/query", {"sql": "VERIFY INTEGRITY"}, timeout=60.0)
    if st != 200:
        return {
            "shard": shard_idx,
            "http_status": st,
            "healthy": False,
            "corruptions": -1,
            "error": raw.decode("utf-8", errors="replace"),
        }
    rows = extract_rows_as_dicts(raw)
    if not rows:
        return {
            "shard": shard_idx,
            "http_status": st,
            "healthy": False,
            "corruptions": -1,
            "error": "empty VERIFY INTEGRITY response",
        }
    r0 = rows[0]
    healthy = bool(r0.get("healthy", False))
    corruptions = int(r0.get("corruptions", 1))
    return {
        "shard": shard_idx,
        "http_status": st,
        "healthy": healthy and corruptions == 0,
        "segments_checked": int(r0.get("segments", 0)),
        "chunks_blake3_verified": int(r0.get("chunks_blake3", 0)),
        "eval_ssts_checked": int(r0.get("eval_ssts", 0)),
        "corruptions": corruptions,
    }


def collect_shard_spans_into_oracle(port: int, oracle: ExternalWriteOracle, page_size: int = 25000) -> int:
    """Record every `(span_id, trace_id)` of one shard and return the number of rows read.

    Each page starts at the `start_ns` where the page before it ended. A server keeps `OFFSET + LIMIT`
    rows of an ordered query in memory, so paging a whole shard with OFFSET would exceed its query
    memory budget. Here it never keeps more than one page.
    """

    def fetch(where: str, offset: int = 0) -> list[tuple[int, str, str]]:
        sql = (
            f"SELECT start_ns, span_id, trace_id FROM spans {where}"
            f"ORDER BY start_ns ASC, span_id ASC LIMIT {page_size}" + (f" OFFSET {offset}" if offset else "")
        )
        st, raw = http_json(port, "POST", "/api/v1/query", {"sql": sql}, timeout=60.0)
        if st != 200:
            raise RuntimeError(f"Shard :{port} audit query failed HTTP {st}: {raw.decode('utf-8', 'replace')}")
        return [
            (int(r["start_ns"]), str(r.get("span_id") or "").strip(), str(r.get("trace_id") or "").strip())
            for r in extract_rows_as_dicts(raw)
        ]

    def record(rows: list[tuple[int, str, str]]) -> int:
        pairs = [(sid, tid) for _, sid, tid in rows if sid]
        if pairs:
            oracle.record_observed_spans(pairs)
        return len(rows)

    total_fetched = 0
    where = ""
    while True:
        rows = fetch(where)
        if len(rows) < page_size:
            return total_fetched + record(rows)
        last_ns = rows[-1][0]
        complete = [row for row in rows if row[0] < last_ns]
        total_fetched += record(complete)
        if complete:
            # More rows with this start_ns can follow, so the next page reads all of them again.
            where = f"WHERE start_ns >= {last_ns} "
            continue
        # One start_ns fills the whole page: read just these rows with OFFSET, then go on behind them.
        offset = 0
        while True:
            rows = fetch(f"WHERE start_ns = {last_ns} ", offset)
            total_fetched += record(rows)
            if len(rows) < page_size:
                break
            offset += page_size
        where = f"WHERE start_ns > {last_ns} "


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="TrajectDB v0.7 Multi-Node WAL-Recovery Chaos & 72h Cloud Soak Harness"
    )
    ap.add_argument(
        "--duration-secs",
        type=int,
        default=30,
        help="Total soak duration in seconds (default: 30; 72h cloud soak = 259200)",
    )
    ap.add_argument(
        "--shards",
        type=int,
        default=3,
        help="Number of live TrajectDB storage shard processes (default: 3)",
    )
    ap.add_argument(
        "--kill-interval-secs",
        type=float,
        default=10.0,
        help="Seconds between Chaos Monkey SIGKILL injections (default: 10)",
    )
    ap.add_argument(
        "--binary",
        type=str,
        default=default_binary_path(),
        help="Path to compiled `trajectdb` binary",
    )
    ap.add_argument("--writers", type=int, default=4, help="Concurrent writer threads (default: 4)")
    ap.add_argument("--readers", type=int, default=3, help="Concurrent SQL reader threads (default: 3)")
    ap.add_argument(
        "--compact-interval-secs",
        type=float,
        default=8.0,
        help="Seconds between live FLUSH+COMPACT cycles (default: 8)",
    )
    ap.add_argument(
        "--outage-secs",
        type=float,
        default=1.0,
        help="Downtime between SIGKILL and shard restart (default: 1.0)",
    )
    ap.add_argument(
        "--object-store",
        type=str,
        default="",
        help="Optional S3/file object store URI (default: local file://<work-dir>/object_store)",
    )
    ap.add_argument("--work-dir", type=str, default="", help="Optional working directory")
    ap.add_argument(
        "--report-path",
        "--report",
        dest="report_path",
        type=str,
        default="",
        help="Path to write structured JSON soak report",
    )
    ap.add_argument(
        "--metrics-port",
        type=int,
        default=0,
        help="Optional Prometheus /metrics port on the soak harness (0 = disabled)",
    )
    ap.add_argument(
        "--max-rss-mb",
        type=float,
        default=4096.0,
        help="Hard ceiling for aggregate cluster RSS in MiB (default: 4096)",
    )
    ap.add_argument(
        "--max-rss-growth-factor",
        type=float,
        default=5.0,
        help="Max allowed peak/baseline RSS ratio above 256 MiB headroom (default: 5.0)",
    )
    ap.add_argument(
        "--rss-warmup-secs",
        type=float,
        default=15.0,
        help="Warm-up window in seconds before capturing the post-warmup RSS baseline (default: 15.0, capped at 25%% of duration)",
    )
    ap.add_argument("--keep-work-dir", action="store_true", help="Do not delete temporary work dir on exit")
    return ap.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    duration_secs = max(5, args.duration_secs)
    num_shards = max(1, args.shards)
    kill_interval = max(1.0, args.kill_interval_secs)
    compact_interval = max(1.0, args.compact_interval_secs)
    binary = Path(args.binary)

    if not binary.exists() or not os.access(binary, os.X_OK):
        print(
            f"ERROR: TrajectDB binary not found or not executable at {binary}. "
            "Build it first with `cargo build --locked --release` or pass `--binary`.",
            file=sys.stderr,
        )
        return 2

    created_temp = False
    if args.work_dir:
        work_dir = Path(args.work_dir)
        work_dir.mkdir(parents=True, exist_ok=True)
    else:
        work_dir = Path(tempfile.mkdtemp(prefix="trajectdb_chaos_soak_"))
        created_temp = True

    report_path = Path(args.report_path) if args.report_path else (work_dir / "chaos_soak_report.json")
    report_path.parent.mkdir(parents=True, exist_ok=True)

    obj_store_uri = args.object_store.strip()
    if not obj_store_uri:
        obj_dir = work_dir / "object_store"
        obj_dir.mkdir(parents=True, exist_ok=True)
        obj_store_uri = f"file://{obj_dir}"

    shard_dirs = [work_dir / f"shard_{i}" for i in range(num_shards)]
    for d in shard_dirs:
        d.mkdir(parents=True, exist_ok=True)
    shard_ports = [free_port() for _ in range(num_shards)]
    coord_port = free_port()

    oracle = ExternalWriteOracle(work_dir / "oracle.sqlite")
    shard_locks = [threading.Lock() for _ in range(num_shards)]
    shard_procs: list[subprocess.Popen | None] = [None] * num_shards
    coord_proc: subprocess.Popen | None = None
    prom_server: http.server.ThreadingHTTPServer | None = None

    started_iso = utc_now_iso()
    t_start = time.monotonic()

    stats_lock = threading.Lock()
    state: dict[str, Any] = {
        "transient_write_errors": 0,
        "queries_ok": 0,
        "queries_transient_errors": 0,
        "query_latencies_ms": [],
        "compactions_ok": 0,
        "compactions_transient_errors": 0,
        "chaos_events": [],
        "rss_samples": [],
        "rss_samples_total": 0,
        "rss_cold_start_mb": None,
        "rss_baseline_mb": None,
        "rss_peak_mb": 0.0,
        "rss_post_warmup_peak_mb": 0.0,
        "rss_post_warmup_count": 0,
        "rss_last_mb": 0.0,
        "seq_batch": 0,
    }
    stop_evt = threading.Event()

    def start_shard(idx: int) -> subprocess.Popen:
        log_path = work_dir / f"shard_{idx}.log"
        log_fh = open(log_path, "ab")
        cmd = [
            str(binary),
            "serve",
            "--data",
            str(shard_dirs[idx]),
            "--node-id",
            f"chaos-shard-{idx}",
            "--bind",
            f"127.0.0.1:{shard_ports[idx]}",
            "--workers",
            "8",
            "--object-store",
            obj_store_uri,
            "--object-store-prefix",
            f"chaos-soak/shard-{idx}",
            "--scrub-interval-secs",
            "0",
        ]
        proc = subprocess.Popen(cmd, stdout=log_fh, stderr=subprocess.STDOUT)
        log_fh.close()
        wait_healthz(shard_ports[idx], timeout=30.0)
        return proc

    def start_coordinator() -> subprocess.Popen:
        spec = ",".join(f"{i}=http://127.0.0.1:{p}" for i, p in enumerate(shard_ports))
        log_path = work_dir / "coordinator.log"
        log_fh = open(log_path, "ab")
        cmd = [
            str(binary),
            "coordinator",
            "--bind",
            f"127.0.0.1:{coord_port}",
            "--shards",
            spec,
            "--workers",
            "16",
            "--allow-insecure-bind",
        ]
        proc = subprocess.Popen(cmd, stdout=log_fh, stderr=subprocess.STDOUT)
        log_fh.close()
        wait_healthz(coord_port, timeout=30.0)
        return proc

    def render_runner_metrics() -> str:
        with stats_lock:
            q_ok = state["queries_ok"]
            q_err = state["queries_transient_errors"]
            w_err = state["transient_write_errors"]
            kills = len(state["chaos_events"])
            comps = state["compactions_ok"]
            last_rss = state["rss_last_mb"]
        elapsed = round(time.monotonic() - t_start, 2)
        return (
            "# TYPE trajectdb_chaos_soak_elapsed_seconds gauge\n"
            f"trajectdb_chaos_soak_elapsed_seconds {elapsed}\n"
            "# TYPE trajectdb_chaos_soak_acked_spans_total counter\n"
            f"trajectdb_chaos_soak_acked_spans_total {oracle.acked_spans_count}\n"
            "# TYPE trajectdb_chaos_soak_write_transient_errors_total counter\n"
            f"trajectdb_chaos_soak_write_transient_errors_total {w_err}\n"
            "# TYPE trajectdb_chaos_soak_queries_ok_total counter\n"
            f"trajectdb_chaos_soak_queries_ok_total {q_ok}\n"
            "# TYPE trajectdb_chaos_soak_queries_transient_errors_total counter\n"
            f"trajectdb_chaos_soak_queries_transient_errors_total {q_err}\n"
            "# TYPE trajectdb_chaos_soak_sigkills_total counter\n"
            f"trajectdb_chaos_soak_sigkills_total {kills}\n"
            "# TYPE trajectdb_chaos_soak_compactions_total counter\n"
            f"trajectdb_chaos_soak_compactions_total {comps}\n"
            "# TYPE trajectdb_chaos_soak_cluster_rss_mb gauge\n"
            f"trajectdb_chaos_soak_cluster_rss_mb {last_rss}\n"
        )

    interrupted_signal: list[int | None] = [None]

    def handle_sigterm(signum, _frame):
        interrupted_signal[0] = signum
        stop_evt.set()

    signal.signal(signal.SIGTERM, handle_sigterm)
    signal.signal(signal.SIGINT, handle_sigterm)

    exit_code = 1
    try:
        if args.metrics_port > 0:
            prom_server = start_prometheus_exporter(args.metrics_port, render_runner_metrics)

        print("=" * 84)
        print(
            f"TrajectDB v0.7 MULTI-NODE WAL-RECOVERY CHAOS & SOAK HARNESS | duration={duration_secs}s "
            f"| shards={num_shards} | kill_interval={kill_interval}s"
        )
        print(f"Host: {platform.system()}/{platform.machine()} ({os.cpu_count()} CPUs) | WorkDir: {work_dir}")
        print(f"Binary: {binary} | ObjectStore: {obj_store_uri}")
        print("=" * 84)

        for i in range(num_shards):
            shard_procs[i] = start_shard(i)
        coord_proc = start_coordinator()
        print(
            f"[T+0.0s] Cluster LIVE: shards={shard_ports} | coordinator=:{coord_port}"
        )

        models = ["claude-4-sonnet", "gpt-5", "gemini-2.5-pro", "deepseek-r1"]
        agents = ["planner_agent", "coder_agent", "verifier_agent", "research_agent"]
        tiers = ["free", "pro", "enterprise"]

        def writer_worker(wid: int) -> None:
            base_ns = int(time.time() * 1_000_000_000) + wid * 1_000_000_000
            while not stop_evt.is_set():
                with stats_lock:
                    batch_id = state["seq_batch"]
                    state["seq_batch"] += 1
                spans = []
                oracle_pairs: list[tuple[str, str]] = []
                for j in range(20):
                    g = batch_id * 20 + j + 1
                    tr_num = (g // 4) + 1
                    tid = f"{tr_num:032x}"
                    sid = f"{g:016x}"
                    oracle_pairs.append((sid, tid))
                    st_ns = base_ns + g * 1_000_000
                    spans.append(
                        {
                            "trace_id": tid,
                            "span_id": sid,
                            "name": f"chaos_step_{j % 4}",
                            "kind": "LLM" if j % 3 != 0 else "TOOL",
                            "start_ns": st_ns,
                            "end_ns": st_ns + (25 + (g % 250)) * 1_000_000,
                            "status": "ERROR" if g % 19 == 0 else "OK",
                            "model": models[g % len(models)],
                            "provider": "anthropic" if g % 2 == 0 else "openai",
                            "agent_name": agents[g % len(agents)],
                            "user_id": f"chaos_user_{tr_num % 100:03d}",
                            "conversation_id": f"conv_{tr_num // 2:06d}",
                            "input_tokens": 150 + (g % 600),
                            "output_tokens": 50 + (g % 250),
                            "cost_usd": round(0.0005 * ((g % 20) + 1), 6),
                            "attributes": {
                                "project_id": f"proj_{tr_num % 10:02d}",
                                "customer": {
                                    "tier": tiers[g % len(tiers)],
                                    "region": "us-east-1" if g % 2 == 0 else "eu-west-1",
                                },
                            },
                        }
                    )
                try:
                    st, _ = http_json(
                        coord_port,
                        "POST",
                        "/api/v1/spans",
                        {"spans": spans},
                        headers={"Idempotency-Key": f"chaos-b-{batch_id}"},
                        timeout=8.0,
                    )
                    if st in (200, 201):
                        oracle.record_acked_batch(oracle_pairs)
                    else:
                        with stats_lock:
                            state["transient_write_errors"] += 1
                except Exception:
                    with stats_lock:
                        state["transient_write_errors"] += 1
                time.sleep(0.02)

        analytical_queries = [
            "SELECT trace_id, span_id, model, cost_usd, start_ns FROM spans ORDER BY start_ns DESC LIMIT 25",
            "SELECT model, COUNT(*) AS cnt, SUM(cost_usd) AS total_cost, P50(duration_ms) AS p50, P95(duration_ms) AS p95, P99(duration_ms) AS p99 FROM spans GROUP BY model",
            "SELECT trace_id, user_id, agent_name, span_count, duration_ms, cost_usd FROM traces ORDER BY cost_usd DESC LIMIT 20",
            "SELECT user_id, trace_count, span_count, total_cost_usd FROM users ORDER BY total_cost_usd DESC LIMIT 20",
            "SELECT conversation_id, user_id, trace_count, span_count, cost_usd FROM conversations ORDER BY cost_usd DESC LIMIT 20",
            "SELECT agent_name, COUNT(*) AS err_cnt FROM spans WHERE status = 'ERROR' GROUP BY agent_name",
            "SELECT trace_id, span_id, model FROM spans WHERE attributes->'customer.tier' = 'enterprise' LIMIT 20",
            "SELECT DATE_TRUNC('minute', start_ns) AS bucket, COUNT(*) AS cnt FROM spans GROUP BY 1 ORDER BY 1 DESC LIMIT 10",
        ]

        def reader_worker(rid: int) -> None:
            q_idx = rid
            while not stop_evt.is_set():
                sql = analytical_queries[q_idx % len(analytical_queries)]
                q_idx += 1
                q0 = time.perf_counter()
                try:
                    st, _ = http_json(coord_port, "POST", "/api/v1/query", {"sql": sql}, timeout=12.0)
                    dt_ms = (time.perf_counter() - q0) * 1000.0
                    if st == 200:
                        with stats_lock:
                            state["queries_ok"] += 1
                            # Reservoir cap for 72h runs so Python RAM stays strictly O(1)
                            lats = state["query_latencies_ms"]
                            if len(lats) < 50_000:
                                lats.append(dt_ms)
                            else:
                                pos = random.randrange(state["queries_ok"])
                                if pos < 50_000:
                                    lats[pos] = dt_ms
                    else:
                        with stats_lock:
                            state["queries_transient_errors"] += 1
                except Exception:
                    with stats_lock:
                        state["queries_transient_errors"] += 1
                time.sleep(0.05)

        def compactor_worker() -> None:
            shard_rr = 0
            while not stop_evt.wait(timeout=compact_interval):
                idx = shard_rr % num_shards
                shard_rr += 1
                port = shard_ports[idx]
                try:
                    st_f, _ = http_json(port, "POST", "/api/v1/admin/flush", {}, timeout=15.0)
                    st_c, _ = http_json(port, "POST", "/api/v1/admin/compact", {}, timeout=30.0)
                    if st_f == 200 and st_c == 200:
                        with stats_lock:
                            state["compactions_ok"] += 1
                    else:
                        with stats_lock:
                            state["compactions_transient_errors"] += 1
                except Exception:
                    with stats_lock:
                        state["compactions_transient_errors"] += 1

        def chaos_monkey_worker() -> None:
            kill_num = 0
            while not stop_evt.wait(timeout=kill_interval):
                if time.monotonic() - t_start >= duration_secs - 2.0:
                    break
                target = kill_num % num_shards
                kill_num += 1
                elapsed = round(time.monotonic() - t_start, 2)

                # Request compaction before the restart. Its overlap with writes is timing dependent.
                def trigger_compact_async(p: int) -> None:
                    try:
                        http_json(p, "POST", "/api/v1/admin/compact", {}, timeout=3.0)
                    except Exception:
                        pass

                threading.Thread(
                    target=trigger_compact_async,
                    args=(shard_ports[target],),
                    daemon=True,
                ).start()
                time.sleep(0.05)

                with shard_locks[target]:
                    proc = shard_procs[target]
                    if proc is None or proc.poll() is not None:
                        continue
                    victim_pid = proc.pid
                    print(
                        f"[T+{elapsed:6.1f}s] CHAOS MONKEY #{kill_num}: SIGKILL (kill -9) "
                        f"shard-{target} (pid={victim_pid}, port=:{shard_ports[target]})!"
                    )
                    try:
                        os.kill(victim_pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    proc.wait(timeout=10)
                    shard_procs[target] = None

                    time.sleep(args.outage_secs)
                    rec0 = time.perf_counter()
                    shard_procs[target] = start_shard(target)
                    rec_ms = round((time.perf_counter() - rec0) * 1000.0, 2)
                    print(
                        f"[T+{time.monotonic() - t_start:6.1f}s] RECOVERED shard-{target} "
                        f"(new_pid={shard_procs[target].pid}) in {rec_ms:.1f}ms from WAL + .tseg!"
                    )
                    with stats_lock:
                        state["chaos_events"].append(
                            {
                                "kill_index": kill_num,
                                "elapsed_secs": elapsed,
                                "shard": target,
                                "signal": "SIGKILL",
                                "killed_pid": victim_pid,
                                "restarted_pid": shard_procs[target].pid,
                                "recovery_ms": rec_ms,
                                "timestamp_utc": utc_now_iso(),
                            }
                        )

        workers: list[threading.Thread] = []
        for w in range(max(1, args.writers)):
            t = threading.Thread(target=writer_worker, args=(w,), daemon=True, name=f"writer-{w}")
            t.start()
            workers.append(t)
        for r in range(max(1, args.readers)):
            t = threading.Thread(target=reader_worker, args=(r,), daemon=True, name=f"reader-{r}")
            t.start()
            workers.append(t)
        t_comp = threading.Thread(target=compactor_worker, daemon=True, name="compactor-driver")
        t_comp.start()
        workers.append(t_comp)
        t_chaos = threading.Thread(target=chaos_monkey_worker, daemon=True, name="chaos-monkey")
        t_chaos.start()
        workers.append(t_chaos)

        rss_warmup_secs = max(0.0, float(args.rss_warmup_secs))
        warmup_cutoff_secs = min(rss_warmup_secs, duration_secs * 0.25)
        sample_interval = min(5.0, max(1.0, duration_secs / 6.0))
        next_sample = sample_interval
        while not stop_evt.is_set():
            elapsed = time.monotonic() - t_start
            if elapsed >= duration_secs:
                break
            if elapsed >= next_sample:
                next_sample += sample_interval
                per_shard_rss = []
                for i in range(num_shards):
                    p = shard_procs[i]
                    per_shard_rss.append(
                        round(process_rss_mb(p.pid), 2) if (p is not None and p.poll() is None) else 0.0
                    )
                coord_rss = (
                    round(process_rss_mb(coord_proc.pid), 2)
                    if (coord_proc is not None and coord_proc.poll() is None)
                    else 0.0
                )
                tot_rss = round(sum(per_shard_rss) + coord_rss, 2)
                sample = {
                    "elapsed_secs": round(elapsed, 1),
                    "total_rss_mb": tot_rss,
                    "coordinator_rss_mb": coord_rss,
                    "shard_rss_mb": per_shard_rss,
                }
                with stats_lock:
                    state["rss_samples_total"] += 1
                    if tot_rss > 0:
                        state["rss_last_mb"] = tot_rss
                        if state["rss_cold_start_mb"] is None:
                            state["rss_cold_start_mb"] = tot_rss
                        if tot_rss > state["rss_peak_mb"]:
                            state["rss_peak_mb"] = tot_rss
                        if elapsed >= warmup_cutoff_secs:
                            state["rss_post_warmup_count"] += 1
                            if state["rss_baseline_mb"] is None:
                                state["rss_baseline_mb"] = tot_rss
                            if tot_rss > state["rss_post_warmup_peak_mb"]:
                                state["rss_post_warmup_peak_mb"] = tot_rss
                    if len(state["rss_samples"]) >= 10_000:
                        state["rss_samples"] = state["rss_samples"][::2]
                    state["rss_samples"].append(sample)
                    q_ok = state["queries_ok"]
                    kills = len(state["chaos_events"])
                    comps = state["compactions_ok"]
                print(
                    f"[T+{elapsed:6.1f}s] acked_spans={oracle.acked_spans_count:>8,} "
                    f"| queries_ok={q_ok:>6,} | compactions={comps:>3} | sigkills={kills:>3} "
                    f"| cluster_rss={tot_rss:6.1f} MiB"
                )
            time.sleep(0.2)

        load_elapsed_secs = time.monotonic() - t_start

        # Clean stop of load & chaos threads
        stop_evt.set()
        for t in workers:
            t.join(timeout=20.0)

        # From here on a step that fails is part of the result. The measurements of a long run are only
        # in memory, so the report is written even when the audit itself cannot finish.
        audit_errors: list[str] = []

        def audit_step(what: str, step: Any, default: Any) -> Any:
            try:
                return step()
            except Exception as exc:
                audit_errors.append(f"{what} did not finish: {type(exc).__name__}: {exc}")
                return default

        # Ensure every shard is up & healthy, then flush it before the final durability audit
        def settle_shard(idx: int) -> None:
            with shard_locks[idx]:
                proc = shard_procs[idx]
                if proc is None or proc.poll() is not None:
                    shard_procs[idx] = start_shard(idx)
                wait_healthz(shard_ports[idx], timeout=20.0)
                st_f, _ = http_json(shard_ports[idx], "POST", "/api/v1/admin/flush", {}, timeout=30.0)
                if st_f != 200:
                    raise RuntimeError(f"HTTP {st_f}")

        for i in range(num_shards):
            audit_step(f"post-soak flush of shard-{i}", lambda i=i: settle_shard(i), None)

        # 1. Exact Durability Audit: collect every persisted (span_id, trace_id) from every shard
        per_shard_counts: list[int | None] = [
            audit_step(
                f"durability audit of shard-{i}",
                lambda i=i: collect_shard_spans_into_oracle(shard_ports[i], oracle),
                None,
            )
            for i in range(num_shards)
        ]
        audit_complete = all(cnt is not None for cnt in per_shard_counts)

        def coordinator_span_count() -> int:
            # A shard that has just been started again can be missing for a moment.
            deadline = time.monotonic() + 15.0
            while True:
                st_cc, raw_cc = http_json(
                    coord_port, "POST", "/api/v1/query", {"sql": "SELECT COUNT(*) AS cnt FROM spans"}, timeout=30.0
                )
                c_rows = extract_rows_as_dicts(raw_cc) if st_cc == 200 else []
                if c_rows:
                    return int(next(iter(c_rows[0].values())))
                if time.monotonic() >= deadline:
                    raise RuntimeError(f"HTTP {st_cc} without a count")
                time.sleep(1.0)

        coord_count = audit_step("coordinator span count", coordinator_span_count, None)

        durability = oracle.audit_zero_loss()
        if not audit_complete:
            # Spans of a shard that could not be read are unknown, not lost.
            durability.update(lost_acknowledged_spans=None, lost_acknowledged_traces=None, sample_lost_span_ids=[])
        durability["audit_complete"] = audit_complete
        durability["coordinator_total_count"] = coord_count
        durability["per_shard_span_counts"] = per_shard_counts

        # 2. Deep Integrity Scrub (`VERIFY INTEGRITY`) on EVERY shard
        integrity_results = [
            audit_step(
                f"VERIFY INTEGRITY of shard-{i}",
                lambda i=i: query_shard_verify_integrity(shard_ports[i], i),
                {"shard": i, "healthy": False, "corruptions": -1, "error": "did not finish"},
            )
            for i in range(num_shards)
        ]
        all_shards_healthy = all(r.get("healthy") is True and r.get("corruptions") == 0 for r in integrity_results)

        # 3. Bounded RSS growth check
        with stats_lock:
            rss_samples = list(state["rss_samples"])
            q_lats = list(state["query_latencies_ms"])
            q_ok = state["queries_ok"]
            q_err = state["queries_transient_errors"]
            w_err = state["transient_write_errors"]
            comps_ok = state["compactions_ok"]
            chaos_events = list(state["chaos_events"])

        with stats_lock:
            rss_samples_total = state["rss_samples_total"]
            cold_start_rss_mb = state["rss_cold_start_mb"] or 0.0
            baseline_rss_mb = (
                state["rss_baseline_mb"]
                if state["rss_baseline_mb"] is not None
                else cold_start_rss_mb
            )
            peak_rss_mb = state["rss_peak_mb"]
            post_warmup_count = state["rss_post_warmup_count"]
            post_warmup_peak_rss_mb = (
                state["rss_post_warmup_peak_mb"] if post_warmup_count > 0 else peak_rss_mb
            )
            final_rss_mb = state["rss_last_mb"]

        rss_ceiling_mb = min(
            args.max_rss_mb,
            max(baseline_rss_mb * args.max_rss_growth_factor, baseline_rss_mb + 256.0),
        )
        rss_bounded = (peak_rss_mb <= args.max_rss_mb) and (
            post_warmup_count == 0 or post_warmup_peak_rss_mb <= rss_ceiling_mb
        )

        was_interrupted = interrupted_signal[0] is not None and load_elapsed_secs < duration_secs

        # Evaluate strict durability assertions
        failures: list[str] = []
        if was_interrupted:
            failures.append(
                f"soak interrupted by signal {interrupted_signal[0]} after {load_elapsed_secs:.1f}s "
                f"(configured duration {duration_secs:.1f}s)"
            )
        failures.extend(audit_errors)
        if durability["acked_spans"] == 0:
            failures.append("zero spans were acknowledged during soak")
        if durability["lost_acknowledged_spans"]:
            failures.append(
                f"DATA LOSS: {durability['lost_acknowledged_spans']} acknowledged spans missing "
                f"(sample: {durability['sample_lost_span_ids'][:5]})"
            )
        if durability.get("wrong_trace_spans", 0) != 0:
            failures.append(
                f"TRACE MISMATCH: {durability['wrong_trace_spans']} acknowledged spans observed under wrong trace_id"
            )
        if durability["lost_acknowledged_traces"]:
            failures.append(
                f"DATA LOSS: {durability['lost_acknowledged_traces']} acknowledged traces missing"
            )
        if not all_shards_healthy:
            failures.append(f"VERIFY INTEGRITY failed on one or more shards: {integrity_results}")
        if not rss_bounded:
            failures.append(
                f"RSS growth exceeded bound: peak={peak_rss_mb:.1f} MiB "
                f"(baseline={baseline_rss_mb:.1f} MiB, ceiling={rss_ceiling_mb:.1f} MiB)"
            )

        passed = len(failures) == 0
        report_status = "PASS" if passed else ("INTERRUPTED" if was_interrupted and len(failures) == 1 else "FAIL")
        report = {
            "status": report_status,
            "interrupted": was_interrupted,
            "interrupted_signal": interrupted_signal[0],
            "version": "trajectdb-v0.7-chaos-soak",
            "started_utc": started_iso,
            "finished_utc": utc_now_iso(),
            "elapsed_secs": round(time.monotonic() - t_start, 2),
            "config": {
                "duration_secs": duration_secs,
                "shards": num_shards,
                "kill_interval_secs": kill_interval,
                "compact_interval_secs": compact_interval,
                "writers": args.writers,
                "readers": args.readers,
                "rss_warmup_secs": rss_warmup_secs,
                "object_store": obj_store_uri,
            },
            "durability": durability,
            "integrity": {
                "all_shards_healthy": all_shards_healthy,
                "per_shard": integrity_results,
            },
            "workload": {
                "acked_batches": oracle.acked_batches_count,
                "transient_write_errors": w_err,
                "queries_ok": q_ok,
                "queries_transient_errors": q_err,
                "query_latency_ms": {
                    "p50": percentile(q_lats, 0.50),
                    "p95": percentile(q_lats, 0.95),
                    "p99": percentile(q_lats, 0.99),
                },
                "compactions_ok": comps_ok,
            },
            "chaos": {
                "sigkills_executed": len(chaos_events),
                "events": chaos_events,
            },
            "memory": {
                "bounded": rss_bounded,
                "cold_start_rss_mb": cold_start_rss_mb,
                "warmup_cutoff_secs": round(warmup_cutoff_secs, 2),
                "baseline_rss_mb": baseline_rss_mb,
                "post_warmup_peak_rss_mb": post_warmup_peak_rss_mb,
                "peak_rss_mb": peak_rss_mb,
                "final_rss_mb": final_rss_mb,
                "rss_ceiling_mb": round(rss_ceiling_mb, 2),
                "samples_recorded": len(rss_samples),
                "samples_total": rss_samples_total,
            },
            "failures": failures,
        }

        report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print("=" * 84)
        print(
            f"CHAOS SOAK {report['status']} | acked_spans={durability['acked_spans']:,} "
            f"| lost_spans={durability['lost_acknowledged_spans'] if audit_complete else 'unknown'} "
            f"| sigkills={len(chaos_events)} | compactions={comps_ok} "
            f"| verify_integrity={'OK' if all_shards_healthy else 'FAIL'} "
            f"| peak_rss={peak_rss_mb:.1f} MiB"
        )
        print(f"Structured JSON report written to: {report_path}")
        if failures:
            for f in failures:
                print(f"  FAILURE: {f}", file=sys.stderr)
            exit_code = 1
        else:
            exit_code = 0
        print("=" * 84)
        return exit_code

    finally:
        stop_evt.set()
        if prom_server is not None:
            try:
                prom_server.shutdown()
            except Exception:
                pass
        stop_proc(coord_proc)
        for p in shard_procs:
            stop_proc(p)
        oracle.close()
        if created_temp and not args.keep_work_dir and exit_code == 0 and args.report_path:
            shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
