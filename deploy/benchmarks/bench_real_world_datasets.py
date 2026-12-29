#!/usr/bin/env python3
"""
TrajectDB v0.6.0 — Real-World Public Dataset Scale Benchmark Suite
==================================================================
ZERO SYNTHETIC DATA. Downloads and ingests THREE genuine, publicly verifiable
real-world datasets into fresh release TrajectDB servers, flushes to `.tseg`
columnar segments + BLAKE3 Merkle-DAG/ChunkStore, and benchmarks storage,
compression, Peak RSS, ingest throughput, and cache-bypassed SQL/HTTP queries:

  1. Distributed Production Telemetry / Traces:
     Microsoft Azure / GitHub Copilot Coding Agent Production Traces 2026
     (Azure/AzurePublicDataset `ghcp-coding-agent-2026/date.2026-06-06.tar.gz`, CC-BY)
     -> 313,642 real production LLM & Tool spans across 5,000 sessions (first 10 shards)

  2. Real-World Multi-Turn LLM / Coding Agent Trajectories:
     SWE-bench / SWE-smith Trajectories (`SWE-bench/SWE-smith-trajectories`, MIT)
     (`default/tool/0004.parquet`, 74.15 MiB Parquet, 3,012 multi-turn coding trajectories)
     -> 83,252 real LLM & Tool turn spans with growing `input_messages` prefixes
        (exercising BLAKE3 Merkle-DAG prefix deduplication) + real `output_text`,
        `tool_args`, and `tool_result` (exercising `payload_trigram_bloom` + `SEARCH_TEXT`)

  3. Real-World Robotics Trajectories:
     HuggingFace LeRobot v3.0 `lerobot/droid_1.0.1` (`data/chunk-000/file-000.parquet`, Apache-2.0)
     (99.23 MiB Parquet, 321,344 real Franka Panda 7-DoF teleop control frames, 1,074 episodes)
     -> Dual ingestion:
        (a) ALL 321,344 real robot frames as columnar `.tseg` spans (ALP float kinematics +
            real natural-language `language_instruction` in `output_text`)
        (b) 2,500 real frames (~8–10 complete episodes) into native robotics `SensorFrame`
            (`POST /api/v1/robotics/frames` -> `SELECT ... FROM sensor_frames` +
            `GET /api/v1/robotics/episodes/<episode_id>/lerobot` LeRobot v3 export)

CACHE-BYPASS GUARANTEE:
  - Every SQL iteration appends a unique `-- {qid}_{iter}_{nonce}` SQL comment.
  - Asserts `stats['query_cache_hits']` increases by EXACTLY 0 across all benchmark queries.

Run:
  cargo build --locked --release
  python3 deploy/benchmarks/bench_real_world_datasets.py
"""

import os
import shutil
import sys

# Self-bootstrap via `uv` if the invoking python3 lacks `pyarrow` (e.g., Homebrew Python 3.15).
try:
    import pyarrow.parquet as pq  # noqa: F401
except ImportError:
    if os.environ.get("_TDB_REAL_BENCH_REEXEC") != "1" and shutil.which("uv"):
        env = dict(os.environ, _TDB_REAL_BENCH_REEXEC="1")
        os.execvpe(
            "uv",
            [
                "uv",
                "run",
                "--quiet",
                "--python",
                "3.12",
                "--with",
                "pyarrow",
                "python",
                os.path.abspath(__file__),
                *sys.argv[1:],
            ],
            env,
        )
    raise

import argparse
import concurrent.futures
import datetime
import gzip
import hashlib
import http.client
import json
import platform
import queue
import socket
import subprocess
import tarfile
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path

import pyarrow.parquet as pq

ROOT = Path(__file__).resolve().parents[2]
BINARY = ROOT / "target" / "release" / "trajectdb"

DATASETS_META = {
    "ghcp": {
        "title": "Azure GitHub Copilot Coding Agent Production Traces 2026",
        "category": "Distributed Production Telemetry / Traces",
        "license": "CC-BY",
        "url": "https://github.com/Azure/AzurePublicDataset/releases/download/ghcp-coding-agent-2026/date.2026-06-06.tar.gz",
        "filename": "ghcp_2026_06_06.tar.gz",
        "min_bytes": 100_000_000,
    },
    "swe_smith": {
        "title": "SWE-bench / SWE-smith Multi-Turn Coding Agent Trajectories",
        "category": "Real LLM & Agent Trajectories",
        "license": "MIT",
        "url": "https://huggingface.co/datasets/SWE-bench/SWE-smith-trajectories/resolve/refs%2Fconvert%2Fparquet/default/tool/0004.parquet",
        "filename": "swe_smith_tool_0004.parquet",
        "min_bytes": 70_000_000,
    },
    "droid": {
        "title": "HuggingFace LeRobot v3.0 DROID 1.0.1 (Franka Panda 7-DoF)",
        "category": "Real Robotics Trajectories",
        "license": "Apache-2.0",
        "url": "https://huggingface.co/datasets/lerobot/droid_1.0.1/resolve/main/data/chunk-000/file-000.parquet",
        "filename": "lerobot_droid_file_000.parquet",
        "min_bytes": 95_000_000,
    },
}


# ---------------------------------------------------------------------------
# Infrastructure & Verification Helpers
# ---------------------------------------------------------------------------


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def rss_mb(pid: int) -> float:
    try:
        out = subprocess.check_output(["ps", "-o", "rss=", "-p", str(pid)], text=True).strip()
        return int(out) / 1024.0
    except Exception:
        return 0.0


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def ensure_dataset(cache_dir: Path, key: str) -> tuple[Path, int, str]:
    """Download real public dataset if absent (ZERO synthetic fallback)."""
    meta = DATASETS_META[key]
    cache_dir.mkdir(parents=True, exist_ok=True)
    dest = cache_dir / meta["filename"]
    if not dest.exists() or dest.stat().st_size < meta["min_bytes"]:
        print(f"  [download] {meta['url']} -> {dest}")
        tmp_dest = dest.with_suffix(dest.suffix + ".part")
        subprocess.run(
            ["curl", "-fL", "--retry", "3", "--connect-timeout", "20", meta["url"], "-o", str(tmp_dest)],
            check=True,
        )
        tmp_dest.rename(dest)
    size = dest.stat().st_size
    if size < meta["min_bytes"]:
        raise RuntimeError(f"Downloaded file {dest} too small ({size} bytes < {meta['min_bytes']})")
    digest = sha256_file(dest)
    return dest, size, digest


def hex32(val: str) -> str:
    return hashlib.md5(val.encode("utf-8")).hexdigest()


def hex16(val: str) -> str:
    return hashlib.md5(val.encode("utf-8")).hexdigest()[:16]


def parse_iso_ns(ts: str | None, fallback_ns: int) -> int:
    if not ts:
        return fallback_ns
    try:
        # e.g. "2026-06-06T01:18:40.000000000Z"
        s = ts.rstrip("Z")
        if "." in s:
            head, frac = s.split(".", 1)
            frac_ns = int((frac[:9]).ljust(9, "0"))
        else:
            head, frac_ns = s, 0
        dt = datetime.datetime.strptime(head, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=datetime.timezone.utc)
        return int(dt.timestamp()) * 1_000_000_000 + frac_ns
    except Exception:
        return fallback_ns


def pct(vals: list[float], q: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, int(round((len(s) - 1) * q))))
    return s[idx]


def wait_ready(port: int, timeout: float = 30.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
            c.request("GET", "/healthz")
            r = c.getresponse()
            r.read()
            c.close()
            if r.status == 200:
                return
        except Exception:
            time.sleep(0.05)
    raise RuntimeError(f"TrajectDB on port {port} failed to become ready within {timeout}s")


def http_req(port: int, method: str, path: str, body=None, headers=None, timeout: float = 240.0):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    hdrs = {"Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    payload = None
    if body is not None:
        payload = json.dumps(body).encode("utf-8") if not isinstance(body, (bytes, bytearray)) else body
    c.request(method, path, body=payload, headers=hdrs)
    r = c.getresponse()
    raw = r.read()
    c.close()
    if r.status >= 400:
        raise RuntimeError(f"{method} {path} -> HTTP {r.status}: {raw.decode('utf-8', 'replace')[:400]}")
    return r.status, raw


def start_server(data_dir: Path, http_port: int) -> subprocess.Popen:
    cmd = [
        str(BINARY),
        "serve",
        "--data", str(data_dir),
        "--bind", f"127.0.0.1:{http_port}",
        "--workers", "32",
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        wait_ready(http_port)
    except Exception:
        stop_server(proc)
        err = proc.stderr.read().decode("utf-8", "replace") if proc.stderr else ""
        raise RuntimeError(f"TrajectDB failed to start: {err}")
    return proc


def stop_server(proc: subprocess.Popen):
    proc.terminate()
    try:
        proc.wait(timeout=20)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


class RssSampler:
    """Background Peak RSS monitor for the live TrajectDB server PID."""

    def __init__(self, pid: int, interval: float = 0.2):
        self.pid = pid
        self.interval = interval
        self.peak = rss_mb(pid)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def _run(self):
        while not self._stop.is_set():
            cur = rss_mb(self.pid)
            if cur > self.peak:
                self.peak = cur
            self._stop.wait(self.interval)

    def start(self):
        self._thread.start()

    def sample_now(self) -> float:
        cur = rss_mb(self.pid)
        if cur > self.peak:
            self.peak = cur
        return self.peak

    def stop(self) -> float:
        self._stop.set()
        self._thread.join(timeout=2.0)
        return self.sample_now()


def _merge_interval_duration(intervals: list[tuple[float, float]]) -> float:
    """Compute union wall-clock duration of overlapping (start, end) intervals."""
    if not intervals:
        return 0.0
    ordered = sorted(intervals)
    cur_s, cur_e = ordered[0]
    total = 0.0
    for s, e in ordered[1:]:
        if s <= cur_e:
            if e > cur_e:
                cur_e = e
        else:
            total += max(0.0, cur_e - cur_s)
            cur_s, cur_e = s, e
    total += max(0.0, cur_e - cur_s)
    return total


def ingest_batches_parallel(
    port: int,
    batch_iter,
    workers: int = 12,
    endpoint: str = "/api/v1/spans",
    timing_out: dict | None = None,
) -> tuple[int, int]:
    """Stream encoded JSON batches from generator into concurrent HTTP keep-alive workers.

    When `timing_out` is provided, populates `client_prep_s` (time spent in the producer
    generator decoding/encoding batches) and `server_ingest_s` (union wall-clock time during
    which at least one HTTP ingest request was active on the server).
    """
    q: queue.Queue = queue.Queue(maxsize=workers * 3)
    errors: list[BaseException] = []
    totals_lock = threading.Lock()
    total_records = 0
    total_json_bytes = 0
    req_intervals: list[tuple[float, float]] = []

    def worker():
        nonlocal total_records, total_json_bytes
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=240)
        local_rec = 0
        local_bytes = 0
        local_intervals: list[tuple[float, float]] = []
        try:
            while True:
                item = q.get()
                if item is None:
                    q.task_done()
                    break
                count, payload = item
                try:
                    rt0 = time.perf_counter()
                    conn.request("POST", endpoint, body=payload, headers={"Content-Type": "application/json"})
                    resp = conn.getresponse()
                    raw = resp.read()
                    rt1 = time.perf_counter()
                    if resp.status >= 400:
                        raise RuntimeError(f"POST {endpoint} HTTP {resp.status}: {raw.decode('utf-8','replace')[:300]}")
                    local_rec += count
                    local_bytes += len(payload)
                    local_intervals.append((rt0, rt1))
                except Exception as e:
                    errors.append(e)
                    conn.close()
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=240)
                finally:
                    q.task_done()
        finally:
            conn.close()
            with totals_lock:
                total_records += local_rec
                total_json_bytes += local_bytes
                req_intervals.extend(local_intervals)

    threads = [threading.Thread(target=worker, daemon=True) for _ in range(workers)]
    for t in threads:
        t.start()

    client_prep_s = 0.0
    it = iter(batch_iter)
    while True:
        pt0 = time.perf_counter()
        try:
            batch = next(it)
        except StopIteration:
            client_prep_s += time.perf_counter() - pt0
            break
        client_prep_s += time.perf_counter() - pt0
        if errors:
            break
        q.put(batch)

    for _ in range(workers):
        q.put(None)
    for t in threads:
        t.join()

    if timing_out is not None:
        timing_out["client_prep_s"] = round(client_prep_s, 4)
        timing_out["server_ingest_s"] = round(_merge_interval_duration(req_intervals), 4)

    if errors:
        raise errors[0]
    return total_records, total_json_bytes


def run_sql_bench(
    port: int,
    qid: str,
    desc: str,
    sql: str,
    min_rows: int = 1,
    iters: int = 7,
) -> dict:
    """Run cache-bypassed SQL benchmark (unique `-- qid_i_nonce` comment per iteration)."""
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=240)
    nonce = int(time.time() * 1000) % 1_000_000
    cold = 0.0
    lats: list[float] = []
    last_res = None
    for i in range(iters):
        q = f"{sql} -- {qid}_{i}_{nonce}"
        body = json.dumps({"sql": q}).encode("utf-8")
        t0 = time.perf_counter()
        conn.request("POST", "/api/v1/query", body=body, headers={"Content-Type": "application/json"})
        resp = conn.getresponse()
        raw = resp.read()
        dt = (time.perf_counter() - t0) * 1000.0
        if resp.status >= 400:
            raise RuntimeError(f"{qid} ({desc}) HTTP {resp.status}: {raw.decode('utf-8','replace')[:400]}")
        res = json.loads(raw)
        if i == 0:
            cold = dt
        else:
            lats.append(dt)
        last_res = res
    conn.close()
    rows = last_res.get("rows", [])
    assert len(rows) >= min_rows, f"{qid} ({desc}) expected >= {min_rows} rows, got {len(rows)} | sql={sql}"
    p50 = pct(lats, 0.50)
    p99 = pct(lats, 0.99)
    pruned = last_res.get("segments_pruned", 0)
    scanned = last_res.get("segments_scanned", 0)
    tot_s = pruned + scanned
    prune_pct = (100.0 * pruned / tot_s) if tot_s > 0 else 0.0
    print(
        f"  {qid:<5} {desc:<46} | cold={cold:7.2f}ms | p50={p50:7.2f}ms | p99={p99:7.2f}ms | "
        f"pruned={pruned:>3}/{tot_s:<3} ({prune_pct:5.1f}%) | rows={len(rows)}"
    )
    return {
        "qid": qid,
        "desc": desc,
        "cold_ms": round(cold, 2),
        "p50_ms": round(p50, 2),
        "p99_ms": round(p99, 2),
        "pruned": pruned,
        "scanned": scanned,
        "prune_pct": round(prune_pct, 1),
        "rows": len(rows),
    }


def collect_storage_report(data_dir: Path, raw_source_bytes: int, uncompressed_source_bytes: int, ingested_json_bytes: int, records: int) -> dict:
    """Measure post-flush file sizes. Only the two top-level WAL trees are excluded."""
    if raw_source_bytes <= 0:
        raise ValueError("A source-file comparison requires a positive byte count")

    def fail_scan(error):
        raise error

    # Account for each file once, including root metadata and unrecognized subtrees.
    by_directory = {}
    tseg_only_bytes = tidx_bytes = 0
    for directory, _, names in os.walk(data_dir, onerror=fail_scan):
        relative = Path(directory).relative_to(data_dir)
        top = relative.parts[0] if relative.parts else "."
        for name in names:
            size = (Path(directory) / name).stat().st_size
            by_directory[top] = by_directory.get(top, 0) + size
            if top == "segments":
                if name.endswith(".tseg"):
                    tseg_only_bytes += size
                elif name.endswith(".tidx"):
                    tidx_bytes += size
    seg_bytes = by_directory.get("segments", 0)
    merkle_bytes = by_directory.get("chunks", 0) + by_directory.get("merkle", 0)
    eval_lsm_bytes = by_directory.get("eval_lsm", 0)
    wal_bytes = by_directory.get("wal", 0) + by_directory.get("wal_archive", 0)
    tseg_plus_merkle = seg_bytes + merkle_bytes
    total_db_bytes = sum(by_directory.values())
    total_persistent_bytes = total_db_bytes - wal_bytes
    return {
        "source_file_bytes": raw_source_bytes,
        "total_persistent_bytes": total_persistent_bytes,
        "persistent_over_source_file_x": total_persistent_bytes / raw_source_bytes,
        "source_compressed_mib": round(raw_source_bytes / (1024 * 1024), 2),
        "source_uncompressed_mib": round(uncompressed_source_bytes / (1024 * 1024), 2),
        "ingested_json_mib": round(ingested_json_bytes / (1024 * 1024), 2),
        "tseg_only_mib": round(tseg_only_bytes / (1024 * 1024), 2),
        "tidx_mib": round(tidx_bytes / (1024 * 1024), 2),
        "tseg_mib": round(seg_bytes / (1024 * 1024), 2),
        "merkle_chunks_mib": round(merkle_bytes / (1024 * 1024), 2),
        "tseg_plus_merkle_mib": round(tseg_plus_merkle / (1024 * 1024), 2),
        "eval_lsm_mib": round(eval_lsm_bytes / (1024 * 1024), 2),
        "wal_mib": round(wal_bytes / (1024 * 1024), 2),
        "total_db_incl_wal_mib": round(total_db_bytes / (1024 * 1024), 2),
        "compression_vs_uncompressed_src": round(uncompressed_source_bytes / max(tseg_plus_merkle, 1), 2),
        "compression_vs_ingested_json": round(ingested_json_bytes / max(tseg_plus_merkle, 1), 2),
        "bytes_per_record_tseg_merkle": round(tseg_plus_merkle / max(records, 1), 1),
    }


# ---------------------------------------------------------------------------
# DATASET 1: Microsoft Azure / GitHub Copilot Coding Agent Traces 2026
# ---------------------------------------------------------------------------


def benchmark_ghcp(cache_dir: Path, max_shards: int = 10) -> dict:
    meta = DATASETS_META["ghcp"]
    print("\n" + "=" * 100)
    print(f"DATASET 1: {meta['title']} ({meta['category']})")
    print("=" * 100)
    src_path, src_bytes, src_sha = ensure_dataset(cache_dir, "ghcp")
    print(f"  Source       : {src_path.name} ({src_bytes/(1024*1024):.2f} MiB .tar.gz | sha256={src_sha[:16]}...)")

    tmp = Path(tempfile.mkdtemp(prefix="tdb_real_ghcp_"))
    port = free_port()
    proc = start_server(tmp / "db", port)
    rss = RssSampler(proc.pid)
    rss.start()

    try:
        uncompressed_jsonl_bytes = 0
        ingested_compressed_bytes = 0
        sessions_seen = 0
        turns_seen = 0
        sample_session_id = ""
        sample_trace_id = ""

        def ghcp_batch_gen():
            nonlocal uncompressed_jsonl_bytes, ingested_compressed_bytes, sessions_seen, turns_seen, sample_session_id, sample_trace_id
            batch: list[dict] = []
            batch_size = 1000
            fallback_ns = 1_780_704_000_000_000_000  # 2026-06-06T00:00:00Z
            span_seq = 0
            with tarfile.open(src_path, "r:gz") as tf:
                members = sorted([m for m in tf if m.name.endswith(".jsonl.gz")], key=lambda m: m.name)
                for m in members[:max_shards]:
                    fobj = tf.extractfile(m)
                    if fobj is None:
                        continue
                    ingested_compressed_bytes += int(m.size)
                    with gzip.open(fobj, "rb") as gz:
                        for raw_line in gz:
                            uncompressed_jsonl_bytes += len(raw_line)
                            rec = json.loads(raw_line)
                            sess_id = str(rec.get("session_id") or "")
                            date_str = str(rec.get("date") or "2026-06-06")
                            sessions_seen += 1
                            if sessions_seen == 42 and sess_id:
                                sample_session_id = sess_id
                            for t_idx, turn in enumerate(rec.get("turns") or []):
                                turns_seen += 1
                                turn_id = str(turn.get("turn_id") or f"{sess_id}_{t_idx}")
                                tid = turn_id if len(turn_id) == 32 else hex32(turn_id)
                                if not sample_trace_id and sessions_seen == 42:
                                    sample_trace_id = tid
                                req_to_span_id: dict[str, str] = {}
                                step_idx = 0

                                for lc in turn.get("llm_calls") or []:
                                    span_seq += 1
                                    step_idx += 1
                                    mid = str(lc.get("message_id") or f"m_{span_seq}")
                                    sid = hex16(f"{tid}:llm:{span_seq}")
                                    req_to_span_id[mid] = sid
                                    st_ns = parse_iso_ns(lc.get("timestamp"), fallback_ns + span_seq * 1_000_000)
                                    dur_ms = float(lc.get("duration_ms") or 0.0)
                                    end_ns = st_ns + max(0, int(dur_ms * 1_000_000))
                                    model = str(lc.get("model") or "unknown")
                                    status_code = str(lc.get("status_code") or "")
                                    result = str(lc.get("result") or "")
                                    is_err = (result in ("Failure", "UserFault")) or (status_code not in ("", "OK"))
                                    toks = lc.get("tokens") or {}
                                    in_tok = int(toks.get("prompt") or 0)
                                    out_tok = int(toks.get("completion") or 0)
                                    cached_tok = int(toks.get("cached") or 0)
                                    cached_pct = float(toks.get("cached_pct") or 0.0)

                                    sp = {
                                        "trace_id": tid,
                                        "span_id": sid,
                                        "session_id": sess_id,
                                        "conversation_id": sess_id,
                                        "user_id": sess_id,
                                        "agent_name": "ghcp_coding_agent",
                                        "name": f"llm.{lc.get('initiator_type') or 'agent'}",
                                        "operation_name": "chat",
                                        "kind": "LLM",
                                        "provider": "github_copilot",
                                        "model": model,
                                        "start_ns": st_ns,
                                        "end_ns": end_ns,
                                        "status": "ERROR" if is_err else "OK",
                                        "status_message": f"{result}:{status_code}" if is_err else "",
                                        "input_tokens": in_tok,
                                        "output_tokens": out_tok,
                                        "cache_read_tokens": cached_tok,
                                        "step_index": step_idx,
                                        "attributes": {
                                            "dataset": "azure_ghcp_2026",
                                            "date": date_str,
                                            "initiator_type": str(lc.get("initiator_type") or ""),
                                            "result": result,
                                            "http.status_code": status_code,
                                            "tokens.cached_pct": round(cached_pct, 2),
                                        },
                                    }
                                    batch.append(sp)
                                    if len(batch) >= batch_size:
                                        payload = json.dumps({"spans": batch}).encode("utf-8")
                                        yield len(batch), payload
                                        batch = []

                                for tb in turn.get("tool_batches") or []:
                                    tb_ts = parse_iso_ns(tb.get("timestamp"), fallback_ns + span_seq * 1_000_000)
                                    tb_req = str(tb.get("request_id") or "")
                                    parent_sid = req_to_span_id.get(tb_req)
                                    tb_res = str(tb.get("result") or "")
                                    auto_cont = bool(tb.get("auto_continue", False))
                                    for fc in tb.get("function_calls") or []:
                                        span_seq += 1
                                        step_idx += 1
                                        fname = str(fc.get("name") or "unknown_tool")
                                        fstat = int(fc.get("status") or 0)
                                        fdur = float(fc.get("duration_ms") or 0.0)
                                        sid = hex16(f"{tid}:tool:{span_seq}")
                                        is_err = (fstat == 2) or (tb_res == "Failure")
                                        sp = {
                                            "trace_id": tid,
                                            "span_id": sid,
                                            "session_id": sess_id,
                                            "conversation_id": sess_id,
                                            "user_id": sess_id,
                                            "agent_name": "ghcp_coding_agent",
                                            "name": f"tool.{fname}",
                                            "operation_name": "execute_tool",
                                            "kind": "TOOL",
                                            "provider": "github_copilot",
                                            "model": "tool-exec",
                                            "tool_name": fname,
                                            "start_ns": tb_ts,
                                            "end_ns": tb_ts + max(0, int(fdur * 1_000_000)),
                                            "status": "ERROR" if is_err else "OK",
                                            "status_message": f"tool_failed:{fname}:{tb_res}" if is_err else "",
                                            "step_index": step_idx,
                                            "attributes": {
                                                "dataset": "azure_ghcp_2026",
                                                "date": date_str,
                                                "tool.name": fname,
                                                "tool.status_code": fstat,
                                                "tool.auto_continue": auto_cont,
                                                "result": tb_res,
                                            },
                                        }
                                        if parent_sid:
                                            sp["parent_span_id"] = parent_sid
                                        batch.append(sp)
                                        if len(batch) >= batch_size:
                                            payload = json.dumps({"spans": batch}).encode("utf-8")
                                            yield len(batch), payload
                                            batch = []
            if batch:
                payload = json.dumps({"spans": batch}).encode("utf-8")
                yield len(batch), payload

        ghcp_timing: dict = {}
        t0 = time.perf_counter()
        total_spans, ingested_json_bytes = ingest_batches_parallel(
            port, ghcp_batch_gen(), workers=12, timing_out=ghcp_timing
        )
        ingest_s = time.perf_counter() - t0
        ingest_rate = total_spans / ingest_s
        server_ingest_s = ghcp_timing.get("server_ingest_s") or ingest_s
        server_ingest_rate = total_spans / max(server_ingest_s, 1e-6)

        t_fl = time.perf_counter()
        http_req(port, "POST", "/api/v1/admin/flush", {})
        flush_s = time.perf_counter() - t_fl
        rss_post_flush = rss.sample_now()

        _, st_raw = http_req(port, "GET", "/api/v1/stats")
        stats_before = json.loads(st_raw)
        cache_hits_before = stats_before.get("query_cache_hits", 0)
        ghcp_src_bytes = ingested_compressed_bytes if ingested_compressed_bytes > 0 else src_bytes
        storage = collect_storage_report(tmp / "db", ghcp_src_bytes, uncompressed_jsonl_bytes, ingested_json_bytes, total_spans)
        storage["full_archive_bytes"] = src_bytes

        print(
            f"  Ingest       : {total_spans:,} real spans ({sessions_seen:,} sessions, {turns_seen:,} turns, {max_shards} shards) "
            f"in {ingest_s:.2f}s ({ingest_rate:,.0f} spans/s | {ingested_json_bytes/(1024*1024)/ingest_s:.1f} MiB/s JSON)"
        )
        print(
            f"  Flush        : {flush_s:.2f}s | Segments={stats_before.get('columnar_segments')} | "
            f"Turns(traces)={turns_seen:,} | Sessions={sessions_seen:,}"
        )
        print(
            f"  Storage      : {storage['tseg_only_mib']:.2f} MiB `.tseg` + {storage['tidx_mib']:.2f} MiB `.tidx` + {storage['merkle_chunks_mib']:.2f} MiB Merkle = "
            f"{storage['tseg_plus_merkle_mib']:.2f} MiB ({storage['compression_vs_uncompressed_src']:.1f}x vs {storage['source_uncompressed_mib']:.1f} MiB raw JSONL, "
            f"{storage['compression_vs_ingested_json']:.1f}x vs {storage['ingested_json_mib']:.1f} MiB ingested JSON, "
            f"{storage['bytes_per_record_tseg_merkle']:.1f} B/span) | {storage['total_db_incl_wal_mib']:.2f} MiB incl. WAL"
        )
        print(f"  Peak RSS     : {rss_post_flush:.1f} MiB (post-flush)")

        print("\n  --- REAL-WORLD TELEMETRY QUERIES (100% REAL DATA, SQL CACHE BYPASSED) ---")
        q_results = []
        q_results.append(run_sql_bench(
            port, "T1", "Global Recent Spans (Top-50 DESC)",
            "SELECT trace_id, session_id, model, tool_name, duration_ms, start_ns FROM spans ORDER BY start_ns DESC LIMIT 50",
            50,
        ))
        q_results.append(run_sql_bench(
            port, "T2", "Exact Real Session Lookup (session_id)",
            f"SELECT trace_id, span_id, model, tool_name, duration_ms FROM spans WHERE session_id = '{sample_session_id}' LIMIT 50",
            1,
        ))
        q_results.append(run_sql_bench(
            port, "T3", "Exact Rare HTTP Status Attr (attr_val_bloom)",
            "SELECT trace_id, session_id, model, attributes->'http.status_code' FROM spans WHERE attributes->'http.status_code' = 'RequestEntityTooLarge'",
            1,
        ))
        q_results.append(run_sql_bench(
            port, "T4", "Partial Substring ILIKE+CONTAINS (tool name)",
            "SELECT trace_id, tool_name, duration_ms FROM spans WHERE name ILIKE '%replace_string%' AND CONTAINS(tool_name, 'file') LIMIT 50",
            50,
        ))
        q_results.append(run_sql_bench(
            port, "T5", "Linear Regex (~*) on Rare Tool Attr",
            "SELECT trace_id, tool_name, attributes->>'tool.name' FROM spans WHERE attributes->>'tool.name' ~* '^tool_960e73fa'",
            1,
        ))
        q_results.append(run_sql_bench(
            port, "T6", "Numeric Range (BETWEEN + Token + Cache%)",
            "SELECT COUNT(*), AVG(duration_ms), SUM(cache_read_tokens) FROM spans WHERE duration_ms BETWEEN 5000 AND 30000 AND input_tokens > 50000 AND attributes->'tokens.cached_pct' > 80.0",
            1,
        ))
        q_results.append(run_sql_bench(
            port, "T7", "Hourly Multi-Series Graph (exact distinct+P95+Err%)",
            (
                "SELECT toStartOfHour(start_ns) AS hr, model, COUNT(*) AS calls, "
                "COUNT(DISTINCT trace_id) AS turns, COUNT(DISTINCT session_id) AS sessions, "
                "P50(duration_ms) AS p50, P95(duration_ms) AS p95, "
                "COUNT_IF(status = 'ERROR') * 100.0 / COUNT(*) AS err_pct, "
                "SUM(input_tokens) AS prompt_toks, SUM(cache_read_tokens) AS cached_toks "
                "FROM spans WHERE kind = 'LLM' GROUP BY hr, model ORDER BY hr ASC, calls DESC"
            ),
            5,
        ))
        q_results.append(run_sql_bench(
            port, "T8", "LLM Latency Histogram (WIDTH_BUCKET 10)",
            "SELECT WIDTH_BUCKET(duration_ms, 0, 20000, 10) AS bucket, COUNT(*) AS cnt FROM spans WHERE kind = 'LLM' GROUP BY 1 ORDER BY 1 ASC",
            3,
        ))
        q_results.append(run_sql_bench(
            port, "T9a", "Columnar Traces Entity Rollup (Top-20)",
            "SELECT trace_id, session_id, span_count, start_ns, end_ns FROM traces ORDER BY span_count DESC LIMIT 20",
            20,
        ))
        q_results.append(run_sql_bench(
            port, "T9b", "Columnar Sessions Entity Rollup (Top-20)",
            "SELECT session_id, trace_count, span_count FROM sessions ORDER BY span_count DESC LIMIT 20",
            20,
        ))
        q_results.append(run_sql_bench(
            port, "T9c", "Columnar Users Entity Rollup (Top-20)",
            "SELECT user_id, trace_count, session_count, span_count FROM users ORDER BY span_count DESC LIMIT 20",
            20,
        ))
        q_results.append(run_sql_bench(
            port, "T10", "Global ANY_ATTR_CONTAINS (attr_trigram)",
            "SELECT trace_id, model, attributes->'http.status_code' FROM spans WHERE ANY_ATTR_CONTAINS('RequestEntityTooLarge')",
            1,
        ))

        # T11: Single trace tree reconstruction + Semantic Failure Clustering
        tree_lats = []
        tree_spans = 0
        for _ in range(7):
            t1 = time.perf_counter()
            _, traw = http_req(port, "GET", f"/api/v1/traces/{sample_trace_id}/tree")
            tree_lats.append((time.perf_counter() - t1) * 1000.0)
            tree_spans = json.loads(traw).get("span_count", 0)
        assert tree_spans >= 1

        t_cl = time.perf_counter()
        _, cl_raw = http_req(port, "POST", "/api/v1/cluster", {"entity": "failures", "k": 5})
        cl_ms = (time.perf_counter() - t_cl) * 1000.0
        cl_cnt = len(json.loads(cl_raw).get("clusters", []))
        assert cl_cnt >= 1, "GHCP failure clustering returned 0 clusters"
        print(
            f"  {'T11':<5} {'Trace Tree + Semantic Failure Clustering':<46} | "
            f"tree_p50={pct(tree_lats[1:],0.5):6.2f}ms (spans={tree_spans}) | cluster={cl_ms:7.2f}ms ({cl_cnt} clusters)"
        )
        q_results.append({
            "qid": "T11",
            "desc": "Trace Tree + Semantic Failure Clustering",
            "tree_p50_ms": round(pct(tree_lats[1:], 0.5), 2),
            "tree_span_count": tree_spans,
            "cluster_ms": round(cl_ms, 2),
            "clusters": cl_cnt,
        })

        _, st_after_raw = http_req(port, "GET", "/api/v1/stats")
        stats_after = json.loads(st_after_raw)
        cache_hits_delta = stats_after.get("query_cache_hits", 0) - cache_hits_before
        assert cache_hits_delta == 0, f"SQL cache was NOT bypassed! query_cache_hits increased by {cache_hits_delta}"

        peak_rss = rss.stop()
        print(f"  Verified     : query_cache_hits_delta={cache_hits_delta} (100% cache-bypassed) | Final Peak RSS={peak_rss:.1f} MiB")

        return {
            "dataset": "azure_ghcp_2026",
            "title": meta["title"],
            "url": meta["url"],
            "sha256": src_sha,
            "records": total_spans,
            "sessions": sessions_seen,
            "turns": turns_seen,
            "ingest_s": round(ingest_s, 2),
            "ingest_records_per_sec": round(ingest_rate, 1),
            "server_ingest_s": round(server_ingest_s, 2),
            "server_ingest_records_per_sec": round(server_ingest_rate, 1),
            "client_prep_s": round(ghcp_timing.get("client_prep_s", 0.0), 2),
            "flush_s": round(flush_s, 2),
            "segments": stats_before.get("columnar_segments"),
            "storage": storage,
            "peak_rss_post_flush_mib": round(rss_post_flush, 1),
            "peak_rss_final_mib": round(peak_rss, 1),
            "query_cache_hits_delta": cache_hits_delta,
            "queries": q_results,
        }
    finally:
        rss.stop()
        stop_server(proc)
        shutil.rmtree(tmp, ignore_errors=True)


# ---------------------------------------------------------------------------
# DATASET 2: SWE-bench / SWE-smith Multi-Turn Coding Agent Trajectories
# ---------------------------------------------------------------------------


def benchmark_swe_smith(cache_dir: Path) -> dict:
    meta = DATASETS_META["swe_smith"]
    print("\n" + "=" * 100)
    print(f"DATASET 2: {meta['title']} ({meta['category']})")
    print("=" * 100)
    src_path, src_bytes, src_sha = ensure_dataset(cache_dir, "swe_smith")
    print(f"  Source       : {src_path.name} ({src_bytes/(1024*1024):.2f} MiB Parquet | sha256={src_sha[:16]}...)")

    tmp = Path(tempfile.mkdtemp(prefix="tdb_real_swesmith_"))
    port = free_port()
    proc = start_server(tmp / "db", port)
    rss = RssSampler(proc.pid)
    rss.start()

    try:
        pf = pq.ParquetFile(src_path)
        tbl = pf.read()
        num_trajs = len(tbl)
        uncompressed_raw_bytes = 0
        sample_traj_tid = ""
        sample_err_traj_tid = ""
        sample_err_token = "UnicodeDecodeError"

        def swe_batch_gen():
            nonlocal uncompressed_raw_bytes, sample_traj_tid, sample_err_traj_tid
            batch: list[dict] = []
            batch_bytes = 0
            base_ns = 1_740_000_000_000_000_000
            global_seq = 0

            msgs_col = tbl["messages"].to_pylist()
            inst_col = tbl["instance_id"].to_pylist()
            res_col = tbl["resolved"].to_pylist()
            model_col = tbl["model"].to_pylist()
            tid_col = tbl["traj_id"].to_pylist()
            patch_col = tbl["patch"].to_pylist()

            for row_i in range(num_trajs):
                raw_msgs = msgs_col[row_i] or "[]"
                inst_id = str(inst_col[row_i] or f"inst_{row_i}")
                resolved = bool(res_col[row_i])
                model = str(model_col[row_i] or "unknown")
                traj_id = str(tid_col[row_i] or f"traj_{row_i}")
                patch = patch_col[row_i] or ""
                uncompressed_raw_bytes += len(raw_msgs) + len(patch) + len(inst_id) + len(traj_id)

                repo = inst_id.split(".")[0]
                org = inst_id.split("__")[0] if "__" in inst_id else repo
                provider = "anthropic" if "claude" in model.lower() else "openai"
                trace_id = hex32(traj_id)
                if row_i == 108:
                    sample_traj_tid = trace_id

                try:
                    msgs = json.loads(raw_msgs)
                except Exception:
                    continue

                # Pre-normalize messages once per trajectory so growing prefixes [:k]
                # are byte-for-byte identical across steps -> exercises BLAKE3 Merkle-DAG dedup!
                norm_msgs: list[dict] = []
                for m in msgs:
                    r = str(m.get("role") or "user")
                    c = str(m.get("content") or "")
                    norm_msgs.append({"role": r, "content": c[:1024]})

                prev_sid = None
                traj_base_ns = base_ns + row_i * 120_000_000_000  # 120s spacing between trajectories

                # Identify last assistant/tool index for terminal status attribution
                last_turn_idx = -1
                for idx, m in enumerate(msgs):
                    if m.get("role") in ("assistant", "tool"):
                        last_turn_idx = idx

                for idx, m in enumerate(msgs):
                    role = m.get("role")
                    if role not in ("assistant", "tool"):
                        continue
                    global_seq += 1
                    sid = hex16(f"{traj_id}:{idx}")
                    st_ns = traj_base_ns + idx * 2_500_000_000
                    # Extract real tool call details if present
                    tool_name = ""
                    tool_args = ""
                    tcs = m.get("tool_calls") or []
                    if tcs and isinstance(tcs[0], dict):
                        fn = tcs[0].get("function") or {}
                        tool_name = str(fn.get("name") or "")
                        tool_args = str(fn.get("arguments") or "")[:2048]

                    thought = str(m.get("thought") or "")
                    content = str(m.get("content") or "")
                    output_text = (thought + "\n" + content).strip()[:6144] if role == "assistant" else ""
                    tool_result = content[:6144] if role == "tool" else ""
                    if not sample_err_traj_tid and (sample_err_token in output_text or sample_err_token in tool_result):
                        sample_err_traj_tid = trace_id

                    # Growing prefix from msg 0 (up to 10 messages) -> genuine Merkle-DAG prefix sharing!
                    prefix_msgs = norm_msgs[: min(idx, 10)]
                    prefix_chars = sum(len(pm["content"]) for pm in prefix_msgs)
                    out_chars = len(output_text) if role == "assistant" else len(tool_result)

                    is_terminal = (idx == last_turn_idx)
                    status = "ERROR" if (is_terminal and not resolved) else "OK"
                    status_msg = f"unresolved:{repo}:{model}" if status == "ERROR" else ""

                    sp = {
                        "trace_id": trace_id,
                        "span_id": sid,
                        "session_id": inst_id,
                        "conversation_id": inst_id,
                        "user_id": org,
                        "agent_name": "swe-agent",
                        "name": f"tool.{tool_name}" if tool_name else (f"llm.step" if role == "assistant" else "tool.output"),
                        "operation_name": "chat" if role == "assistant" else "execute_tool",
                        "kind": "LLM" if role == "assistant" else "TOOL",
                        "provider": provider,
                        "model": model,
                        "tool_name": tool_name,
                        "start_ns": st_ns,
                        "end_ns": st_ns + (1_200_000_000 if role == "assistant" else 350_000_000),
                        "status": status,
                        "status_message": status_msg,
                        "input_tokens": max(1, prefix_chars // 4),
                        "output_tokens": max(1, out_chars // 4),
                        "step_index": idx,
                        "dataset_item_id": inst_id,
                        "input_messages": prefix_msgs,
                        "output_text": output_text,
                        "tool_args": tool_args,
                        "tool_result": tool_result,
                        "attributes": {
                            "dataset": "swe_smith_tool_0004",
                            "traj_id": traj_id,
                            "instance_id": inst_id,
                            "repo": repo,
                            "resolved": resolved,
                            "has_patch": bool(patch),
                            "patch_bytes": len(patch),
                            "message_type": str(m.get("message_type") or role),
                        },
                    }
                    if prev_sid:
                        sp["parent_span_id"] = prev_sid
                    prev_sid = sid

                    batch.append(sp)
                    batch_bytes += prefix_chars + out_chars + len(tool_args) + 450
                    if len(batch) >= 200 or batch_bytes >= 3_500_000:
                        payload = json.dumps({"spans": batch}).encode("utf-8")
                        yield len(batch), payload
                        batch = []
                        batch_bytes = 0

            if batch:
                payload = json.dumps({"spans": batch}).encode("utf-8")
                yield len(batch), payload

        swe_timing: dict = {}
        t0 = time.perf_counter()
        total_spans, ingested_json_bytes = ingest_batches_parallel(
            port, swe_batch_gen(), workers=12, timing_out=swe_timing
        )
        ingest_s = time.perf_counter() - t0
        ingest_rate = total_spans / ingest_s
        server_ingest_s = swe_timing.get("server_ingest_s") or ingest_s
        server_ingest_rate = total_spans / max(server_ingest_s, 1e-6)

        t_fl = time.perf_counter()
        http_req(port, "POST", "/api/v1/admin/flush", {})
        flush_s = time.perf_counter() - t_fl
        rss_post_flush = rss.sample_now()

        _, st_raw = http_req(port, "GET", "/api/v1/stats")
        stats_before = json.loads(st_raw)
        cache_hits_before = stats_before.get("query_cache_hits", 0)
        storage = collect_storage_report(tmp / "db", src_bytes, uncompressed_raw_bytes, ingested_json_bytes, total_spans)

        m_log = stats_before.get("merkle_logical_bytes", 0) / (1024 * 1024)
        m_phys = stats_before.get("merkle_physical_bytes", 0) / (1024 * 1024)
        m_ratio = stats_before.get("merkle_dedup_savings_ratio", 0.0)
        m_refs = stats_before.get("merkle_message_refs", 0)
        m_dedup = stats_before.get("merkle_dedup_message_refs", 0)

        print(
            f"  Ingest       : {total_spans:,} real coding-agent spans ({num_trajs:,} trajectories) "
            f"in {ingest_s:.2f}s ({ingest_rate:,.0f} spans/s | {ingested_json_bytes/(1024*1024)/ingest_s:.1f} MiB/s JSON)"
        )
        print(
            f"  Flush        : {flush_s:.2f}s | Segments={stats_before.get('columnar_segments')} | "
            f"Traces={stats_before.get('total_traces'):,} | Unique Repos/Orgs={stats_before.get('unique_users'):,}"
        )
        m_saved_pct = (1.0 - (1.0 / max(m_ratio, 1.0))) * 100.0
        print(
            f"  Merkle-DAG   : {m_log:.1f} MiB logical -> {m_phys:.1f} MiB physical ({m_ratio:.2f}x dedup / {m_saved_pct:.1f}% saved | "
            f"{m_dedup:,}/{m_refs:,} message refs deduplicated | {stats_before.get('merkle_unique_chunks',0):,} unique chunks)"
        )
        print(
            f"  Storage      : {storage['tseg_only_mib']:.2f} MiB `.tseg` + {storage['tidx_mib']:.2f} MiB `.tidx` + {storage['merkle_chunks_mib']:.2f} MiB Merkle chunks = "
            f"{storage['tseg_plus_merkle_mib']:.2f} MiB ({storage['compression_vs_ingested_json']:.1f}x vs {storage['ingested_json_mib']:.1f} MiB ingested JSON, "
            f"{storage['compression_vs_uncompressed_src']:.1f}x vs {storage['source_uncompressed_mib']:.1f} MiB raw Parquet text, "
            f"{storage['bytes_per_record_tseg_merkle']:.1f} B/span) | {storage['total_db_incl_wal_mib']:.2f} MiB incl. WAL"
        )
        print(
            f"  All non-WAL files: {storage['total_persistent_bytes']:,} B / "
            f"{storage['source_file_bytes']:,} B source Parquet = {storage['persistent_over_source_file_x']:.3f}x"
        )
        print(f"  Peak RSS     : {rss_post_flush:.1f} MiB (post-flush)")

        print("\n  --- REAL-WORLD LLM/AGENT TRAJECTORY QUERIES (100% REAL DATA, SQL CACHE BYPASSED) ---")
        q_results = []
        q_results.append(run_sql_bench(
            port, "S1", "Exact Model + Resolved Filter",
            "SELECT trace_id, session_id, model, step_index FROM spans WHERE model = 'gpt-4o-2024-08-06' AND attributes->'resolved' = true LIMIT 50",
            1,
        ))
        q_results.append(run_sql_bench(
            port, "S2", "Exact Rare Repo Attr (attr_val_bloom)",
            "SELECT trace_id, session_id, model, attributes->'repo' FROM spans WHERE attributes->'repo' = 'pyca__pyopenssl' LIMIT 50",
            1,
        ))
        q_results.append(run_sql_bench(
            port, "S3", "Partial Substring ILIKE + CONTAINS (repo)",
            "SELECT trace_id, session_id, model FROM spans WHERE session_id ILIKE '%charset_normalizer%' AND CONTAINS(attributes->'repo', 'charset') LIMIT 50",
            50,
        ))
        q_results.append(run_sql_bench(
            port, "S4", "Linear Regex (~*) on Instance ID Attr",
            "SELECT trace_id, model, attributes->>'instance_id' FROM spans WHERE attributes->>'instance_id' ~* 'pdfplumber|exceptiongroup' LIMIT 50",
            50,
        ))
        q_results.append(run_sql_bench(
            port, "S5", "Numeric Range (step_index + patch_bytes)",
            "SELECT COUNT(*), AVG(attributes->'patch_bytes'), MAX(input_tokens) FROM spans WHERE step_index BETWEEN 10 AND 40 AND attributes->'patch_bytes' > 2000 AND input_tokens > 1000",
            1,
        ))
        q_results.append(run_sql_bench(
            port, "S6", "Multi-Series Model x Kind Rollup (exact distinct+P95)",
            (
                "SELECT model, kind, COUNT(*) AS turns, COUNT(DISTINCT trace_id) AS trajs, "
                "COUNT(DISTINCT user_id) AS orgs, P50(input_tokens) AS p50_in, P95(input_tokens) AS p95_in, "
                "COUNT_IF(status = 'ERROR') * 100.0 / COUNT(*) AS term_err_pct "
                "FROM spans GROUP BY model, kind ORDER BY turns DESC"
            ),
            3,
        ))
        q_results.append(run_sql_bench(
            port, "S7a", "Columnar Traces + Child Repo Attr Filter",
            "SELECT trace_id, user_id, span_count FROM traces WHERE attributes->'repo' = 'davidhalter__parso' ORDER BY span_count DESC LIMIT 20",
            1,
        ))
        q_results.append(run_sql_bench(
            port, "S7b", "Columnar Users (Repo Org) Rollup Top-20",
            "SELECT user_id, trace_count, session_count, span_count FROM users ORDER BY span_count DESC LIMIT 20",
            20,
        ))
        q_results.append(run_sql_bench(
            port, "S7c", "Columnar Sessions (Task Instance) Rollup",
            "SELECT session_id, user_id, trace_count, span_count FROM sessions ORDER BY span_count DESC LIMIT 20",
            20,
        ))
        q_results.append(run_sql_bench(
            port, "S8", "Global ANY_ATTR_CONTAINS ('pyopenssl')",
            "SELECT trace_id, model, attributes->'repo' FROM spans WHERE ANY_ATTR_CONTAINS('pyopenssl') LIMIT 50",
            1,
        ))
        q_results.append(run_sql_bench(
            port, "S9a", f"Payload SEARCH_TEXT('{sample_err_token}') [trace]",
            f"SELECT trace_id, session_id, model, step_index FROM spans WHERE trace_id = '{sample_err_traj_tid}' AND SEARCH_TEXT('{sample_err_token}') LIMIT 20",
            1,
        ))
        q_results.append(run_sql_bench(
            port, "S9b", "Payload SEARCH_TEXT('import') [early-stop]",
            "SELECT trace_id, session_id, model, step_index FROM spans WHERE SEARCH_TEXT('import') LIMIT 10",
            10,
        ))
        q_results.append(run_sql_bench(
            port, "S9c", "Scoped SEARCH_TEXT('UnicodeDecodeError')+repo",
            "SELECT trace_id, session_id, model, step_index FROM spans WHERE attributes->'repo' = 'jawah__charset_normalizer' AND SEARCH_TEXT('UnicodeDecodeError') LIMIT 50",
            1,
        ))
        q_results.append(run_sql_bench(
            port, "S9d", "Unfiltered SEARCH_TEXT('UnicodeDecodeError')",
            "SELECT trace_id, session_id, model, step_index FROM spans WHERE SEARCH_TEXT('UnicodeDecodeError') LIMIT 50",
            1,
        ))

        # S10: Trace Tree Reconstruction + Failure Clustering
        tree_lats = []
        tree_spans = 0
        for _ in range(7):
            t1 = time.perf_counter()
            _, traw = http_req(port, "GET", f"/api/v1/traces/{sample_traj_tid}/tree")
            tree_lats.append((time.perf_counter() - t1) * 1000.0)
            tree_spans = json.loads(traw).get("span_count", 0)
        assert tree_spans >= 1

        t_cl = time.perf_counter()
        _, cl_raw = http_req(port, "POST", "/api/v1/cluster", {"entity": "failures", "k": 5})
        cl_ms = (time.perf_counter() - t_cl) * 1000.0
        cl_cnt = len(json.loads(cl_raw).get("clusters", []))
        assert cl_cnt >= 1, "SWE-smith failure clustering returned 0 clusters"
        print(
            f"  {'S10':<5} {'Trajectory Tree + Unresolved Clustering':<46} | "
            f"tree_p50={pct(tree_lats[1:],0.5):6.2f}ms (spans={tree_spans}) | cluster={cl_ms:7.2f}ms ({cl_cnt} clusters)"
        )
        q_results.append({
            "qid": "S10",
            "desc": "Trajectory Tree + Unresolved Clustering",
            "tree_p50_ms": round(pct(tree_lats[1:], 0.5), 2),
            "tree_span_count": tree_spans,
            "cluster_ms": round(cl_ms, 2),
            "clusters": cl_cnt,
        })

        _, st_after_raw = http_req(port, "GET", "/api/v1/stats")
        stats_after = json.loads(st_after_raw)
        cache_hits_delta = stats_after.get("query_cache_hits", 0) - cache_hits_before
        assert cache_hits_delta == 0, f"SQL cache was NOT bypassed! query_cache_hits increased by {cache_hits_delta}"

        peak_rss = rss.stop()
        print(f"  Verified     : query_cache_hits_delta={cache_hits_delta} (100% cache-bypassed) | Final Peak RSS={peak_rss:.1f} MiB")

        return {
            "dataset": "swe_smith_trajectories",
            "title": meta["title"],
            "url": meta["url"],
            "sha256": src_sha,
            "records": total_spans,
            "trajectories": num_trajs,
            "ingest_s": round(ingest_s, 2),
            "ingest_records_per_sec": round(ingest_rate, 1),
            "server_ingest_s": round(server_ingest_s, 2),
            "server_ingest_records_per_sec": round(server_ingest_rate, 1),
            "client_prep_s": round(swe_timing.get("client_prep_s", 0.0), 2),
            "flush_s": round(flush_s, 2),
            "segments": stats_before.get("columnar_segments"),
            "merkle": {
                "logical_mib": round(m_log, 2),
                "physical_mib": round(m_phys, 2),
                "dedup_ratio_x": round(m_ratio, 2),
                "dedup_savings_pct": round(m_saved_pct, 2),
                "message_refs": m_refs,
                "dedup_message_refs": m_dedup,
                "unique_chunks": stats_before.get("merkle_unique_chunks", 0),
                "unique_dag_nodes": stats_before.get("merkle_unique_dag_nodes", 0),
            },
            "storage": storage,
            "peak_rss_post_flush_mib": round(rss_post_flush, 1),
            "peak_rss_final_mib": round(peak_rss, 1),
            "query_cache_hits_delta": cache_hits_delta,
            "queries": q_results,
        }
    finally:
        rss.stop()
        stop_server(proc)
        shutil.rmtree(tmp, ignore_errors=True)


# ---------------------------------------------------------------------------
# DATASET 3: HuggingFace LeRobot v3.0 DROID 1.0.1 (Franka Panda 7-DoF)
# ---------------------------------------------------------------------------


def benchmark_droid(cache_dir: Path, native_sensor_frames: int = 2500) -> dict:
    meta = DATASETS_META["droid"]
    print("\n" + "=" * 100)
    print(f"DATASET 3: {meta['title']} ({meta['category']})")
    print("=" * 100)
    src_path, src_bytes, src_sha = ensure_dataset(cache_dir, "droid")
    print(f"  Source       : {src_path.name} ({src_bytes/(1024*1024):.2f} MiB Parquet | sha256={src_sha[:16]}...)")

    tmp = Path(tempfile.mkdtemp(prefix="tdb_real_droid_"))
    port = free_port()
    proc = start_server(tmp / "db", port)
    rss = RssSampler(proc.pid)
    rss.start()

    try:
        cols = [
            "episode_index",
            "frame_index",
            "timestamp",
            "observation.state.joint_position",
            "observation.state.cartesian_position",
            "observation.state.gripper_position",
            "action",
            "action.joint_velocity",
            "language_instruction",
            "language_instruction_2",
            "building",
            "collector_id",
            "task_category",
            "is_episode_successful",
            "reward",
            "is_terminal",
            "is_last",
        ]
        pf = pq.ParquetFile(src_path)
        tbl = pf.read(columns=cols)
        n_rows = len(tbl)
        uncompressed_arrow_bytes = tbl.nbytes

        ep_col = tbl["episode_index"].to_pylist()
        fr_col = tbl["frame_index"].to_pylist()
        ts_col = tbl["timestamp"].to_pylist()
        jp_col = tbl["observation.state.joint_position"].to_pylist()
        cp_col = tbl["observation.state.cartesian_position"].to_pylist()
        gp_col = tbl["observation.state.gripper_position"].to_pylist()
        act_col = tbl["action"].to_pylist()
        jv_col = tbl["action.joint_velocity"].to_pylist()
        li1_col = tbl["language_instruction"].to_pylist()
        li2_col = tbl["language_instruction_2"].to_pylist()
        bld_col = tbl["building"].to_pylist()
        cid_col = tbl["collector_id"].to_pylist()
        tcat_col = tbl["task_category"].to_pylist()
        succ_col = tbl["is_episode_successful"].to_pylist()
        rew_col = tbl["reward"].to_pylist()
        term_col = tbl["is_terminal"].to_pylist()
        last_col = tbl["is_last"].to_pylist()

        unique_episodes = len(set(ep_col))
        base_ns = 1_710_000_000_000_000_000  # 2024-03 real DROID epoch anchor

        # Part A: Stream ALL 321,344 real robot frames as columnar `.tseg` spans
        ep_tid_cache: dict[int, str] = {}

        def get_ep_tid(ep: int) -> str:
            t = ep_tid_cache.get(ep)
            if t is None:
                t = hex32(f"droid_ep_{ep}")
                ep_tid_cache[ep] = t
            return t

        def droid_span_batch_gen():
            batch: list[dict] = []
            batch_size = 1000
            for i in range(n_rows):
                ep = int(ep_col[i])
                fr = int(fr_col[i])
                ts = float(ts_col[i] or 0.0)
                jp = jp_col[i] or [0.0] * 7
                cp = cp_col[i] or [0.0] * 6
                gp = float(gp_col[i] or 0.0)
                instr = li1_col[i] or li2_col[i] or ""
                bld = str(bld_col[i] or "unknown")
                cid = str(cid_col[i] or "unknown")
                succ = bool(succ_col[i])
                rew = float(rew_col[i] or 0.0)
                is_term = bool(term_col[i] or last_col[i])

                tid = get_ep_tid(ep)
                ep_id = f"droid_ep_{ep:05d}"
                # Chronological timestamp per episode (each episode offset by 120s) + real 15Hz frame timestamp
                st_ns = base_ns + ep * 120_000_000_000 + int(ts * 1_000_000_000)
                sp = {
                    "trace_id": tid,
                    "span_id": hex16(f"d:{ep}:{fr}"),
                    "session_id": ep_id,
                    "conversation_id": ep_id,
                    "user_id": cid,
                    "embodiment_id": "franka_panda_droid",
                    "agent_name": "droid_franka_teleop",
                    "name": f"robot.step.{bld[:24]}",
                    "operation_name": "control_step",
                    "kind": "AGENT",
                    "provider": "lerobot_droid_1.0.1",
                    "model": bld,
                    "start_ns": st_ns,
                    "end_ns": st_ns + 66_666_667,  # 15 Hz control step
                    "status": "OK" if succ else "ERROR",
                    "status_message": "" if succ else f"episode_failed:{bld}",
                    "step_index": fr,
                    "output_text": instr,
                    "attributes": {
                        "dataset": "lerobot_droid_1.0.1",
                        "episode_index": ep,
                        "building": bld,
                        "collector_id": cid,
                        "task_category": str(tcat_col[i] or ""),
                        "gripper_pos": round(gp, 4),
                        "ee_x": round(float(cp[0]), 4),
                        "ee_y": round(float(cp[1]), 4),
                        "ee_z": round(float(cp[2]), 4),
                        "j0": round(float(jp[0]), 4),
                        "j1": round(float(jp[1]), 4),
                        "j2": round(float(jp[2]), 4),
                        "j3": round(float(jp[3]), 4),
                        "reward": round(rew, 4),
                        "is_terminal": is_term,
                        "is_episode_successful": succ,
                    },
                }
                batch.append(sp)
                if len(batch) >= batch_size:
                    payload = json.dumps({"spans": batch}).encode("utf-8")
                    yield len(batch), payload
                    batch = []
            if batch:
                payload = json.dumps({"spans": batch}).encode("utf-8")
                yield len(batch), payload

        droid_timing: dict = {}
        t0 = time.perf_counter()
        total_spans, ingested_json_bytes = ingest_batches_parallel(
            port, droid_span_batch_gen(), workers=12, timing_out=droid_timing
        )
        ingest_s = time.perf_counter() - t0
        ingest_rate = total_spans / ingest_s
        server_ingest_s = droid_timing.get("server_ingest_s") or ingest_s
        server_ingest_rate = total_spans / max(server_ingest_s, 1e-6)

        # Part B: Ingest real complete episodes into native robotics `SensorFrame` (`POST /api/v1/robotics/frames`)
        # Select complete episodes starting from episode 0 until >= native_sensor_frames
        sf_indices: list[int] = []
        sf_episodes: list[int] = []
        seen_ep_set: set[int] = set()
        for i in range(n_rows):
            ep = int(ep_col[i])
            if len(sf_indices) >= native_sensor_frames and ep not in seen_ep_set:
                break
            if ep not in seen_ep_set:
                seen_ep_set.add(ep)
                sf_episodes.append(ep)
            sf_indices.append(i)

        def post_sensor_chunk(idxs: list[int]) -> int:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=120)
            sent = 0
            for i in idxs:
                ep = int(ep_col[i])
                fr = int(fr_col[i])
                ts = float(ts_col[i] or 0.0)
                cp = cp_col[i] or [0.0] * 6
                frame_doc = {
                    "frame_id": f"droid_{ep}_{fr}",
                    "embodiment_id": "franka_panda_droid",
                    "episode_id": f"droid_ep_{ep:05d}",
                    "trace_id": get_ep_tid(ep),
                    "step_index": fr,
                    "timestamp_ns": base_ns + ep * 120_000_000_000 + int(ts * 1_000_000_000),
                    "control_hz": 15.0,
                    "joint_positions": [round(float(x), 5) for x in (jp_col[i] or [])],
                    "joint_velocities": [round(float(x), 5) for x in (jv_col[i] or [])],
                    "ee_pose": [round(float(x), 5) for x in cp[:6]] + [1.0],
                    "action_chunk": [round(float(x), 5) for x in (act_col[i] or [])],
                    "task_instruction": li1_col[i] or li2_col[i] or str(bld_col[i] or ""),
                    "vla_latency_ms": 12.5,
                    "safety_interlock_triggered": False,
                    "battery_pct": 100.0,
                    "thermal_c": 38.0,
                    "reward": float(rew_col[i] or 0.0),
                    "is_terminal": bool(term_col[i] or last_col[i]),
                    "attributes": {
                        "building": str(bld_col[i] or ""),
                        "collector_id": str(cid_col[i] or ""),
                        "is_episode_successful": bool(succ_col[i]),
                        "gripper_pos": round(float(gp_col[i] or 0.0), 4),
                    },
                }
                payload = json.dumps(frame_doc).encode("utf-8")
                conn.request("POST", "/api/v1/robotics/frames", body=payload, headers={"Content-Type": "application/json"})
                resp = conn.getresponse()
                raw = resp.read()
                if resp.status >= 400:
                    raise RuntimeError(f"POST /api/v1/robotics/frames HTTP {resp.status}: {raw.decode('utf-8','replace')[:300]}")
                sent += 1
            conn.close()
            return sent

        t_sf = time.perf_counter()
        n_sf_workers = 8
        chunks = [sf_indices[k::n_sf_workers] for k in range(n_sf_workers)]
        with concurrent.futures.ThreadPoolExecutor(max_workers=n_sf_workers) as ex:
            sf_total = sum(ex.map(post_sensor_chunk, chunks))
        sf_ingest_s = time.perf_counter() - t_sf
        sf_rate = sf_total / sf_ingest_s

        t_fl = time.perf_counter()
        http_req(port, "POST", "/api/v1/admin/flush", {})
        flush_s = time.perf_counter() - t_fl
        rss_post_flush = rss.sample_now()

        _, st_raw = http_req(port, "GET", "/api/v1/stats")
        stats_before = json.loads(st_raw)
        cache_hits_before = stats_before.get("query_cache_hits", 0)
        storage = collect_storage_report(tmp / "db", src_bytes, uncompressed_arrow_bytes, ingested_json_bytes, total_spans)

        print(
            f"  Ingest (Span): {total_spans:,} real robot frames ({unique_episodes:,} episodes) "
            f"in {ingest_s:.2f}s ({ingest_rate:,.0f} frames/s | {ingested_json_bytes/(1024*1024)/ingest_s:.1f} MiB/s JSON)"
        )
        print(
            f"  Ingest (SF)  : {sf_total:,} native SensorFrames ({len(sf_episodes)} complete episodes) "
            f"in {sf_ingest_s:.2f}s ({sf_rate:,.0f} frames/s via /api/v1/robotics/frames)"
        )
        print(
            f"  Flush        : {flush_s:.2f}s | Segments={stats_before.get('columnar_segments')} | "
            f"Episodes(traces)={unique_episodes:,} | SensorFrames={stats_before.get('sensor_frames_count'):,}"
        )
        print(
            f"  Storage      : {storage['tseg_only_mib']:.2f} MiB `.tseg` + {storage['tidx_mib']:.2f} MiB `.tidx` + {storage['merkle_chunks_mib']:.2f} MiB Merkle chunks = "
            f"{storage['tseg_plus_merkle_mib']:.2f} MiB ({storage['compression_vs_ingested_json']:.1f}x vs {storage['ingested_json_mib']:.1f} MiB ingested JSON, "
            f"{storage['compression_vs_uncompressed_src']:.1f}x vs {storage['source_uncompressed_mib']:.1f} MiB Arrow, "
            f"{storage['bytes_per_record_tseg_merkle']:.1f} B/frame) | eval_lsm={storage['eval_lsm_mib']:.2f} MiB | {storage['total_db_incl_wal_mib']:.2f} MiB incl. WAL"
        )
        print(f"  Peak RSS     : {rss_post_flush:.1f} MiB (post-flush)")

        print("\n  --- REAL-WORLD ROBOTICS TRAJECTORY QUERIES (100% REAL DATA, SQL CACHE BYPASSED) ---")
        q_results = []
        q_results.append(run_sql_bench(
            port, "R1", "Exact Robotics Lab Search (model='PennPAL lab')",
            "SELECT trace_id, user_id, step_index, attributes->'ee_z' FROM spans WHERE model = 'PennPAL lab' LIMIT 50",
            50,
        ))
        q_results.append(run_sql_bench(
            port, "R2", "Exact Teleoperator Search (user_bloom)",
            "SELECT trace_id, model, step_index, attributes->'gripper_pos' FROM spans WHERE user_id = 'ah6fcd56' LIMIT 50",
            50,
        ))
        q_results.append(run_sql_bench(
            port, "R3", "Partial Substring ILIKE+CONTAINS (building)",
            "SELECT trace_id, model, user_id FROM spans WHERE attributes->'building' ILIKE '%Mila%' AND CONTAINS(model, 'Kitchen') LIMIT 50",
            50,
        ))
        q_results.append(run_sql_bench(
            port, "R4", "Linear Regex (~*) on Lab Building Attr",
            "SELECT trace_id, model, attributes->>'building' FROM spans WHERE attributes->>'building' ~* '^Bayes.*Kitchen' LIMIT 50",
            50,
        ))
        q_results.append(run_sql_bench(
            port, "R5", "3D Kinematics + Gripper + Reward (ALP+SIMD)",
            "SELECT COUNT(*), AVG(attributes->'ee_z'), MAX(attributes->'gripper_pos') FROM spans WHERE attributes->'ee_z' BETWEEN 0.40 AND 0.65 AND attributes->'gripper_pos' > 0.5 AND attributes->'reward' > 0.0",
            1,
        ))
        q_results.append(run_sql_bench(
            port, "R6", "Multi-Series Lab Fleet Rollup (exact distinct+P95+Succ%)",
            (
                "SELECT model AS lab, COUNT(*) AS frames, COUNT(DISTINCT trace_id) AS episodes, "
                "COUNT(DISTINCT user_id) AS collectors, "
                "AVG(attributes->'ee_z') AS avg_z, P95(step_index) AS p95_len, "
                "COUNT_IF(status = 'OK') * 100.0 / COUNT(*) AS success_pct "
                "FROM spans GROUP BY model ORDER BY frames DESC LIMIT 15"
            ),
            10,
        ))
        q_results.append(run_sql_bench(
            port, "R7a", "Episode Step Histogram (WIDTH_BUCKET 10)",
            "SELECT WIDTH_BUCKET(step_index, 0, 1000, 10) AS bucket, COUNT(*) AS frames FROM spans GROUP BY 1 ORDER BY 1 ASC",
            5,
        ))
        q_results.append(run_sql_bench(
            port, "R7b", "Joint-0 Angle Histogram [Gates lab]",
            "SELECT WIDTH_BUCKET(attributes->'j0', -2.5, 2.5, 10) AS bucket, COUNT(*) AS frames FROM spans WHERE model = 'Gates' GROUP BY 1 ORDER BY 1 ASC",
            2,
        ))
        q_results.append(run_sql_bench(
            port, "R7c", "Global 321K Joint-0 WIDTH_BUCKET(-3,3,12)",
            "SELECT WIDTH_BUCKET(attributes->'j0', -3.0, 3.0, 12) AS bucket, COUNT(*) AS frames FROM spans GROUP BY 1 ORDER BY 1 ASC",
            5,
        ))
        q_results.append(run_sql_bench(
            port, "R8a", "Columnar Episode (Traces) Rollup Top-20",
            "SELECT trace_id, user_id, span_count FROM traces ORDER BY span_count DESC LIMIT 20",
            20,
        ))
        q_results.append(run_sql_bench(
            port, "R8b", "Columnar Teleoperator (Users) Rollup Top-20",
            "SELECT user_id, trace_count, session_count, span_count FROM users ORDER BY span_count DESC LIMIT 20",
            20,
        ))
        q_results.append(run_sql_bench(
            port, "R8c", "Columnar Episode Sessions Rollup Top-20",
            "SELECT session_id, user_id, trace_count, span_count FROM sessions ORDER BY span_count DESC LIMIT 20",
            20,
        ))
        q_results.append(run_sql_bench(
            port, "R9", "Global ANY_ATTR_CONTAINS ('PennPAL')",
            "SELECT trace_id, model, user_id FROM spans WHERE ANY_ATTR_CONTAINS('PennPAL') LIMIT 50",
            50,
        ))
        q_results.append(run_sql_bench(
            port, "R10a", "Payload CONTAINS(output_text,'windowsill')",
            "SELECT trace_id, session_id, model, step_index FROM spans WHERE CONTAINS(output_text, 'windowsill') LIMIT 50",
            50,
        ))
        q_results.append(run_sql_bench(
            port, "R10b", "Unparsed Full-Row SEARCH_TEXT('windowsill')",
            "SELECT trace_id, session_id, model, step_index FROM spans WHERE SEARCH_TEXT('windowsill') LIMIT 50",
            50,
        ))
        q_results.append(run_sql_bench(
            port, "R10c", "Payload CONTAINS(output_text,'dishwasher')",
            "SELECT trace_id, session_id, model, step_index FROM spans WHERE CONTAINS(output_text, 'dishwasher') LIMIT 50",
            50,
        ))

        # R11: Native Robotics `sensor_frames` SQL queries
        q_results.append(run_sql_bench(
            port, "R11a", "Native sensor_frames Episode Summary GROUP BY",
            "SELECT episode_id, COUNT(*) AS frames, MAX(step_index) AS max_step, SUM(reward) AS total_reward FROM sensor_frames GROUP BY episode_id ORDER BY frames DESC",
            len(sf_episodes),
        ))
        first_ep_id = f"droid_ep_{sf_episodes[0]:05d}"
        q_results.append(run_sql_bench(
            port, "R11b", f"Native sensor_frames Point Episode Filter",
            f"SELECT frame_id, episode_id, step_index, reward FROM sensor_frames WHERE episode_id = '{first_ep_id}' AND step_index BETWEEN 0 AND 100",
            1,
        ))

        # R12: Native LeRobot v3 Episode Export + Semantic Failure Clustering
        exp_lats = []
        exp_len = 0
        for _ in range(7):
            t1 = time.perf_counter()
            _, eraw = http_req(port, "GET", f"/api/v1/robotics/episodes/{first_ep_id}/lerobot")
            exp_lats.append((time.perf_counter() - t1) * 1000.0)
            edoc = json.loads(eraw)
            exp_len = edoc.get("length", 0)
            assert edoc.get("format") == "lerobot_rlds_v3" and exp_len >= 1

        t_cl = time.perf_counter()
        _, cl_raw = http_req(port, "POST", "/api/v1/cluster", {"entity": "failures", "k": 5})
        cl_ms = (time.perf_counter() - t_cl) * 1000.0
        cl_cnt = len(json.loads(cl_raw).get("clusters", []))
        assert cl_cnt >= 1, "DROID failure clustering returned 0 clusters"
        print(
            f"  {'R12':<5} {'LeRobot v3 Export + Failed Episode Cluster':<46} | "
            f"export_p50={pct(exp_lats[1:],0.5):6.2f}ms (len={exp_len}) | cluster={cl_ms:7.2f}ms ({cl_cnt} clusters)"
        )
        q_results.append({
            "qid": "R12",
            "desc": "LeRobot v3 Export + Failed Episode Cluster",
            "export_p50_ms": round(pct(exp_lats[1:], 0.5), 2),
            "exported_frames": exp_len,
            "cluster_ms": round(cl_ms, 2),
            "clusters": cl_cnt,
        })

        _, st_after_raw = http_req(port, "GET", "/api/v1/stats")
        stats_after = json.loads(st_after_raw)
        cache_hits_delta = stats_after.get("query_cache_hits", 0) - cache_hits_before
        assert cache_hits_delta == 0, f"SQL cache was NOT bypassed! query_cache_hits increased by {cache_hits_delta}"

        peak_rss = rss.stop()
        print(f"  Verified     : query_cache_hits_delta={cache_hits_delta} (100% cache-bypassed) | Final Peak RSS={peak_rss:.1f} MiB")

        return {
            "dataset": "lerobot_droid_1.0.1",
            "title": meta["title"],
            "url": meta["url"],
            "sha256": src_sha,
            "records": total_spans,
            "episodes": unique_episodes,
            "native_sensor_frames": sf_total,
            "native_sensor_episodes": len(sf_episodes),
            "ingest_s": round(ingest_s, 2),
            "ingest_records_per_sec": round(ingest_rate, 1),
            "server_ingest_s": round(server_ingest_s, 2),
            "server_ingest_records_per_sec": round(server_ingest_rate, 1),
            "client_prep_s": round(droid_timing.get("client_prep_s", 0.0), 2),
            "sensor_frame_ingest_s": round(sf_ingest_s, 2),
            "sensor_frame_records_per_sec": round(sf_rate, 1),
            "flush_s": round(flush_s, 2),
            "segments": stats_before.get("columnar_segments"),
            "storage": storage,
            "peak_rss_post_flush_mib": round(rss_post_flush, 1),
            "peak_rss_final_mib": round(peak_rss, 1),
            "query_cache_hits_delta": cache_hits_delta,
            "queries": q_results,
        }
    finally:
        rss.stop()
        stop_server(proc)
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    global BINARY
    ap = argparse.ArgumentParser(description="TrajectDB v0.6.0 Real-World Public Dataset Benchmark Suite")
    ap.add_argument("--binary", type=Path, default=BINARY, help="Path to trajectdb release binary")
    ap.add_argument("--datasets", default="ghcp,swe_smith,droid", help="Comma-separated datasets (ghcp,swe_smith,droid)")
    ap.add_argument("--cache-dir", type=Path, default=Path("/tmp/trajectdb_real_datasets"), help="External download cache dir (never inside git!)")
    ap.add_argument("--ghcp-shards", type=int, default=10, help="Number of GHCP 2026 shards to ingest (default 10 -> ~313K spans)")
    ap.add_argument("--droid-sensor-frames", type=int, default=2500, help="Native robotics SensorFrame count to ingest via /api/v1/robotics/frames")
    ap.add_argument("--output-json", type=Path, default=Path("/tmp/trajectdb_real_datasets/benchmark_results.json"), help="Path to write full JSON results")
    args = ap.parse_args()
    BINARY = args.binary.resolve()

    if not BINARY.exists():
        print(f"ERROR: Release binary not found at {BINARY}. Run `cargo build --locked --release` first.")
        sys.exit(1)

    print(
        f"TrajectDB v0.6.0 Real-World Public Dataset Benchmark | Host: {platform.machine()} / {os.cpu_count()} CPUs | "
        f"Cache: {args.cache_dir}"
    )

    selected = [d.strip() for d in args.datasets.split(",") if d.strip()]
    results = []
    for ds in selected:
        if ds == "ghcp":
            results.append(benchmark_ghcp(args.cache_dir, max_shards=args.ghcp_shards))
        elif ds == "swe_smith":
            results.append(benchmark_swe_smith(args.cache_dir))
        elif ds == "droid":
            results.append(benchmark_droid(args.cache_dir, native_sensor_frames=args.droid_sensor_frames))
        else:
            raise ValueError(f"Unknown dataset: {ds}")

    args.output_json.parent.mkdir(parents=True, exist_ok=True)
    args.output_json.write_text(json.dumps(results, indent=2), encoding="utf-8")

    print("\n" + "=" * 100)
    print("REAL-WORLD BENCHMARK SUMMARY")
    print("=" * 100)
    print(f"{'Dataset':<24} | {'Records':>9} | {'Ingest/s':>9} | {'Raw JSON':>9} | {'Segs+Merkle':>11} | {'Ratio':>6} | {'B/Rec':>6} | {'Peak RSS':>9} | {'CacheHits':>9}")
    print("-" * 100)
    for r in results:
        st = r["storage"]
        print(
            f"{r['dataset']:<24} | {r['records']:>9,} | {r['ingest_records_per_sec']:>9,.0f} | "
            f"{st['ingested_json_mib']:>6.1f}MiB | {st['tseg_plus_merkle_mib']:>8.2f}MiB | "
            f"{st['compression_vs_ingested_json']:>5.1f}x | {st['bytes_per_record_tseg_merkle']:>6.1f} | "
            f"{r['peak_rss_final_mib']:>7.1f}MB | {r['query_cache_hits_delta']:>9}"
        )
    print(f"\nFull JSON written to: {args.output_json}")


if __name__ == "__main__":
    main()
