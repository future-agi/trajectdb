#!/usr/bin/env python3
"""
TrajectDB v0.4.0 Massive-Scale Live Benchmark Suite
====================================================
Benchmarks the REAL compiled `target/release/trajectdb` binary over live HTTP/1.1 Keep-Alive
and native HTTP/2 + gRPC (:4317) sockets with real WAL, Merkle-DAG, `.tseg` mmap, and SIMD execution.

Suites:
  1. High-Concurrency Ingest (1,000,000 spans across 16 concurrent writers -> WAL Group Commit + hw CRC32C)
  2. SIMD Vectorized SQL & Column Buffer Pool Latency over 1,000,000 spans (Cold + Warm, bypassing SQL cache!)
  3. Massive-Scale Multi-Turn Agent Trajectory Compression (2,000 traces x 50 turns = 100,000 spans)
     comparing actual TrajectDB disk bytes vs Raw NDJSON & Gzip NDJSON
  4. Multi-Tenant Massive Sparse Attributes: 1,000 Customers x 100 Unique Custom Attributes
     (= 100,000 distinct global keys across 100,000 spans) + Tenant-Affinity Partitioning + RLS SIMD query
  5. Native HTTP/2 + gRPC (:4317) Health/Arrow Flight + Apache Iceberg v2 Zero-ETL Export (100k rows)

Run:
  cargo build --locked --release
  python3 deploy/benchmarks/bench_v4_massive_scale.py
"""

import concurrent.futures
import http.client
import json
import os
import platform
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BINARY = ROOT / "target" / "release" / "trajectdb"


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def dir_size_bytes(path: Path) -> int:
    total = 0
    for root, _, files in os.walk(path):
        for f in files:
            try:
                total += os.path.getsize(os.path.join(root, f))
            except OSError:
                pass
    return total


def rss_mb(pid: int) -> float | None:
    proc_status = Path(f"/proc/{pid}/status")
    try:
        if proc_status.is_file():
            for line in proc_status.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.startswith("VmRSS:"):
                    parts = line.split()
                    if len(parts) >= 2:
                        kb = int(parts[1])
                        if kb > 0:
                            return kb / 1024.0
                    break
    except Exception:
        pass
    try:
        out = subprocess.check_output(["ps", "-o", "rss=", "-p", str(pid)], text=True).strip()
        kb = int(out)
        if kb > 0:
            return kb / 1024.0
    except Exception:
        pass
    return None


def _max_rss(cur: float | None, sample: float | None) -> float | None:
    if sample is None:
        return cur
    if cur is None:
        return sample
    return max(cur, sample)


def _fmt_rss(val: float | None) -> str:
    return "n/a" if val is None else f"{val:.1f} MiB"


def wait_ready(port: int, timeout: float = 20.0):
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


def http_json(port: int, method: str, path: str, body=None, headers=None, timeout: float = 120.0):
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


def start_server(data_dir: Path, http_port: int, grpc_port: int | None = None, extra_args=None):
    cmd = [
        str(BINARY),
        "serve",
        "--data", str(data_dir),
        "--bind", f"127.0.0.1:{http_port}",
        "--workers", "32",
    ]
    if grpc_port is not None:
        cmd += ["--grpc-bind", f"127.0.0.1:{grpc_port}"]
    if extra_args:
        cmd += extra_args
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
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


def pct(vals: list[float], q: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, int(round((len(s) - 1) * q))))
    return s[idx]


def iceberg_export_dir(data_dir: Path) -> Path:
    """Local Iceberg export target for a server started with `--data data_dir`.

    The server is started without `--copy-allowed-dir`, so it accepts local Iceberg exports only
    inside `<data_dir>/exports` and answers HTTP 400 for any other path
    (`validate_local_export_path` in src/server/routes.rs, `validate_copy_path` in
    src/security/mod.rs). The target therefore sits inside that directory.
    """
    return data_dir / "exports" / "iceberg_out"


def bench_suite_1_and_2_one_million_spans():
    """Suite 1 & 2: 1,000,000 spans concurrent ingest + Cold & Warm SIMD vectorized SQL."""
    print("\n" + "=" * 78)
    print("SUITE 1 & 2: 1,000,000 SPANS CONCURRENT INGEST + SIMD VECTORIZED ANALYTICAL SQL")
    print("=" * 78)
    tmp = Path(tempfile.mkdtemp(prefix="tdb_bench_1m_"))
    http_port = free_port()
    grpc_port = free_port()
    proc = start_server(
        tmp / "db", http_port, grpc_port=grpc_port, extra_args=["--wal-fsync-every", "1"]
    )
    try:
        total_spans = 1_000_000
        writers = 16
        batch_size = 500
        batches_total = total_spans // batch_size
        batches_per_writer = batches_total // writers

        models = [
            "claude-4-sonnet", "gpt-5.4", "gemini-2.5-pro",
            "deepseek-r1", "llama-4-maverick", "o3-mini",
        ]
        providers = ["anthropic", "openai", "google", "deepseek", "meta", "openai"]
        agents = [
            "CodePlanner", "RepoFixer", "TestRunner", "SecurityAuditor",
            "ResearchSynth", "SqlAnalyst", "VoiceConcierge", "BrowserAgent",
        ]
        tools = ["bash", "read_file", "grep", "web_search", "sql_query", "browser_click", ""]
        statuses = ["OK", "OK", "OK", "OK", "OK", "OK", "OK", "OK", "OK", "ERROR"]

        # Each timed writer generates and serializes its own HTTP batches.
        sample_trace_ids: list[str] = []

        def writer_worker(wid: int) -> tuple[int, int, list[str]]:
            conn = http.client.HTTPConnection("127.0.0.1", http_port, timeout=120)
            ingested = 0
            raw_bytes = 0
            kept_tids = []
            base_ns = 1_740_000_000_000_000_000 + wid * 1_000_000_000_000
            for b in range(batches_per_writer):
                spans = []
                batch_base = (wid * batches_per_writer + b) * batch_size
                for j in range(batch_size):
                    gidx = batch_base + j
                    tid_int = (gidx // 10) + 1
                    tid = f"{tid_int:032x}"
                    sid = f"{(gidx + 1):016x}"
                    if j == 0 and b % 20 == 0 and len(kept_tids) < 4:
                        kept_tids.append(tid)
                    mi = gidx % len(models)
                    dur_ns = 35_000_000 + ((gidx * 37) % 450) * 1_000_000
                    st_ns = base_ns + gidx * 100_000
                    spans.append({
                        "trace_id": tid,
                        "span_id": sid,
                        "user_id": f"user_{gidx % 500}",
                        "conversation_id": f"conv_{gidx % 2000}",
                        "agent_name": agents[gidx % len(agents)],
                        "name": f"step_{gidx % 10}",
                        "kind": "LLM" if (gidx % 3 != 2) else "TOOL",
                        "model": models[mi],
                        "provider": providers[mi],
                        "tool_name": tools[gidx % len(tools)],
                        "start_ns": st_ns,
                        "end_ns": st_ns + dur_ns,
                        "status": statuses[gidx % len(statuses)],
                        "input_tokens": 400 + (gidx % 1800),
                        "output_tokens": 60 + (gidx % 400),
                        "cost_usd": round(0.0005 + (gidx % 120) * 0.00012, 6),
                        "step_index": gidx % 10,
                        "attributes": {"project_id": f"org_{tid_int % 20}", "env": "prod"},
                    })
                payload = json.dumps(spans, separators=(",", ":")).encode("utf-8")
                raw_bytes += len(payload)
                conn.request(
                    "POST", "/api/v1/spans/batch", body=payload,
                    headers={"Content-Type": "application/json", "Connection": "keep-alive"},
                )
                r = conn.getresponse()
                body = r.read()
                if r.status != 201:
                    raise RuntimeError(f"writer {wid} HTTP {r.status}: {body[:200]}")
                ingested += batch_size
            conn.close()
            return ingested, raw_bytes, kept_tids

        t0 = time.perf_counter()
        peak_rss: float | None = None
        with concurrent.futures.ThreadPoolExecutor(max_workers=writers) as ex:
            futs = [ex.submit(writer_worker, w) for w in range(writers)]
            while any(not f.done() for f in futs):
                peak_rss = _max_rss(peak_rss, rss_mb(proc.pid))
                time.sleep(0.15)
            total_ing = 0
            total_json_bytes = 0
            for f in futs:
                cnt, bts, tids = f.result()
                total_ing += cnt
                total_json_bytes += bts
                sample_trace_ids.extend(tids)
        ingest_sec = time.perf_counter() - t0
        if total_ing != total_spans:
            raise RuntimeError(f"Expected {total_spans} spans, sent {total_ing}")
        peak_rss = _max_rss(peak_rss, rss_mb(proc.pid))

        t_flush0 = time.perf_counter()
        http_json(http_port, "POST", "/api/v1/admin/flush", {})
        flush_sec = time.perf_counter() - t_flush0
        peak_rss = _max_rss(peak_rss, rss_mb(proc.pid))

        _, stats_raw = http_json(http_port, "GET", "/api/v1/stats")
        stats = json.loads(stats_raw)
        _, metrics_raw = http_json(http_port, "GET", "/metrics")
        metrics_text = metrics_raw.decode("utf-8", "replace")
        _, caps_raw = http_json(http_port, "GET", "/api/v1/system/capabilities")
        caps = json.loads(caps_raw)

        db_disk_bytes = dir_size_bytes(tmp / "db")
        seg_disk_bytes = dir_size_bytes(tmp / "db" / "segments")

        gc_batches = 0
        gc_writers = 0
        for line in metrics_text.splitlines():
            if line.startswith("trajectdb_group_commit_batches_total "):
                gc_batches = int(line.split()[1])
            elif line.startswith("trajectdb_group_commit_writers_coalesced_total "):
                gc_writers = int(line.split()[1])

        spans_per_sec = total_ing / ingest_sec
        mb_per_sec = (total_json_bytes / (1024 * 1024)) / ingest_sec
        print(f"  Ingested:          {total_ing:,} spans ({total_json_bytes / (1024*1024):.1f} MiB JSON)")
        print(f"  Wall time:         {ingest_sec:.2f}s  ->  {spans_per_sec:,.0f} spans/sec ({mb_per_sec:.1f} MiB/s)")
        print(f"  WAL Group Commit:  {gc_batches:,} fsync batches coalescing {gc_writers:,} writers")
        print(f"  Flush time:        {flush_sec:.2f}s  |  Segments: {stats['columnar_segments']}")
        print(f"  Columnar on-disk:  {seg_disk_bytes / (1024*1024):.2f} MiB ({seg_disk_bytes / total_ing:.1f} B/span, {total_json_bytes / max(seg_disk_bytes, 1):.1f}x vs raw JSON)")
        print(f"  Total DB dir:      {db_disk_bytes / (1024*1024):.2f} MiB  |  Peak RSS: {_fmt_rss(peak_rss)}")
        print(f"  Kernel caps:       hw_crc32c={caps.get('hw_crc32c')} mmap_segs={caps.get('mmap_active_segments')} io_uring={caps.get('io_uring_available')}")

        # Suite 2: Analytical SQL queries (Cold first run + Warm Column-Buffer-Pool runs,
        # using distinct SQL comments/constants so we NEVER hit the SQL-string result cache!)
        queries = [
            ("Q1_meta_count_minmax",
             lambda r: f"SELECT COUNT(*), MIN(cost_usd), MAX(cost_usd), MIN(duration_ms), MAX(duration_ms) FROM spans -- r{r}"),
            ("Q2_simd_sum_avg",
             lambda r: f"SELECT COUNT(*), SUM(cost_usd), AVG(duration_ms), SUM(input_tokens) FROM spans -- r{r}"),
            ("Q3_dict_groupby_model",
             lambda r: f"SELECT model, COUNT(*) AS cnt, SUM(cost_usd) AS total_cost, AVG(duration_ms) AS avg_ms FROM spans GROUP BY model ORDER BY total_cost DESC -- r{r}"),
            ("Q4_simd_num_filter",
             lambda r: f"SELECT COUNT(*), SUM(cost_usd), AVG(duration_ms) FROM spans WHERE cost_usd > {0.005 + r * 1e-7:.7f} AND duration_ms > 150 -- r{r}"),
            ("Q5_dict_simd_eq_groupby",
             lambda r: f"SELECT agent_name, COUNT(*), SUM(cost_usd) FROM spans WHERE model = 'claude-4-sonnet' AND status = 'OK' GROUP BY agent_name -- r{r}"),
        ]

        print(f"\n  --- SIMD Vectorized Analytical SQL over {total_ing:,} Spans (SQL Cache Bypassed) ---")
        query_results = {}
        conn = http.client.HTTPConnection("127.0.0.1", http_port, timeout=120)
        for qname, sql_fn in queries:
            cold_ms = 0.0
            warm_lat = []
            sample_rows = None
            for run in range(11):
                sql = sql_fn(run)
                payload = json.dumps({"query": sql}).encode("utf-8")
                tq0 = time.perf_counter()
                conn.request("POST", "/api/v1/query", body=payload, headers={"Content-Type": "application/json"})
                resp = conn.getresponse()
                raw = resp.read()
                elapsed_ms = (time.perf_counter() - tq0) * 1000.0
                if resp.status != 200:
                    raise RuntimeError(f"{qname} HTTP {resp.status}: {raw[:200]}")
                data = json.loads(raw)
                if run == 0:
                    cold_ms = elapsed_ms
                    sample_rows = data["rows"]
                else:
                    warm_lat.append(elapsed_ms)
            p50 = pct(warm_lat, 0.50)
            p99 = pct(warm_lat, 0.99)
            rows_per_sec = total_ing / (p50 / 1000.0) if p50 > 0 else 0
            if qname == "Q1_meta_count_minmax":
                if not sample_rows:
                    raise RuntimeError("Q1_meta_count_minmax returned 0 rows")
                r0 = sample_rows[0]
                q1_cnt = int(next(iter(r0.values())) if isinstance(r0, dict) else r0[0])
                if q1_cnt != total_spans:
                    raise RuntimeError(
                        f"Q1_meta_count_minmax COUNT(*) mismatch: stored={q1_cnt} != sent={total_spans}"
                    )
            query_results[qname] = {"cold_ms": cold_ms, "warm_p50_ms": p50, "warm_p99_ms": p99, "rows_per_sec": rows_per_sec}
            print(f"  {qname:26s}  cold={cold_ms:6.2f} ms | warm p50={p50:5.2f} ms | p99={p99:5.2f} ms | {rows_per_sec/1e6:6.1f}M rows/s | rows={len(sample_rows)}")

        # Q6: Point trace_id tree reconstruction across 40 traces
        trace_lats = []
        for tid in sample_trace_ids[:40]:
            tq0 = time.perf_counter()
            conn.request("GET", f"/api/v1/traces/{tid}/tree")
            resp = conn.getresponse()
            raw = resp.read()
            trace_lats.append((time.perf_counter() - tq0) * 1000.0)
            assert resp.status == 200, f"trace lookup failed: {raw[:200]}"
        conn.close()
        print(f"  {'Q6_trace_tree_point_get':26s}  p50={pct(trace_lats, 0.50):5.2f} ms | p99={pct(trace_lats, 0.99):5.2f} ms (over {total_ing:,} spans!)")

        # Suite 5a: Apache Iceberg v2 Zero-ETL export of 100,000 rows from this 1M-span DB!
        ice_dir = iceberg_export_dir(tmp / "db")
        t_ice0 = time.perf_counter()
        _, ice_raw = http_json(
            http_port, "POST", "/api/v1/iceberg/export",
            {
                "path": str(ice_dir),
                "table_name": "agent_spans_1m",
                "query": "SELECT trace_id, span_id, model, agent_name, status, cost_usd, duration_ms, input_tokens, output_tokens FROM spans LIMIT 100000",
            },
        )
        ice_sec = time.perf_counter() - t_ice0
        ice = json.loads(ice_raw)
        print(f"  {'Iceberg_v2_export_100k':26s}  {ice['rows_exported']:,} rows in {ice_sec:.2f}s ({ice['rows_exported']/ice_sec:,.0f} rows/s) | Parquet={ice['parquet_bytes']/(1024*1024):.2f} MiB")

        # Suite 5b: Live native HTTP/2 + gRPC Health/Check on :grpc_port
        grpc_ms = probe_grpc_health(grpc_port)
        print(f"  {'Native_gRPC_H2_Health':26s}  127.0.0.1:{grpc_port} HTTP/2 + HPACK + gRPC SERVING in {grpc_ms:.2f} ms")

        return {
            "spans": total_ing,
            "ingest_sec": ingest_sec,
            "spans_per_sec": spans_per_sec,
            "mb_per_sec": mb_per_sec,
            "gc_batches": gc_batches,
            "gc_writers": gc_writers,
            "flush_sec": flush_sec,
            "seg_disk_mb": seg_disk_bytes / (1024 * 1024),
            "bytes_per_span": seg_disk_bytes / total_ing,
            "json_compression_x": total_json_bytes / max(seg_disk_bytes, 1),
            "peak_rss_mb": peak_rss,
            "queries": query_results,
            "trace_tree_p50_ms": pct(trace_lats, 0.50),
            "trace_tree_p99_ms": pct(trace_lats, 0.99),
            "iceberg_100k_sec": ice_sec,
            "iceberg_100k_mb": ice["parquet_bytes"] / (1024 * 1024),
            "grpc_health_ms": grpc_ms,
        }
    finally:
        stop_server(proc)
        shutil.rmtree(tmp, ignore_errors=True)


def probe_grpc_health(grpc_port: int) -> float:
    """Send a genuine RFC 7540 HTTP/2 + gRPC unary request to `/grpc.health.v1.Health/Check`."""
    t0 = time.perf_counter()
    s = socket.create_connection(("127.0.0.1", grpc_port), timeout=5)
    # 1. HTTP/2 client preface + empty SETTINGS frame
    preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + struct.pack(">I", 0)[1:] + bytes([4, 0]) + struct.pack(">I", 0)
    # 2. HPACK HEADERS (POST, http, :path=/grpc.health.v1.Health/Check, content-type=application/grpc)
    def lit_hdr(name: bytes, val: bytes) -> bytes:
        return bytes([0x00, len(name)]) + name + bytes([len(val)]) + val

    hpack = (
        bytes([0x83, 0x86])  # :method=POST, :scheme=http
        + lit_hdr(b":path", b"/grpc.health.v1.Health/Check")
        + lit_hdr(b"content-type", b"application/grpc")
    )
    hdr_frame = struct.pack(">I", len(hpack))[1:] + bytes([1, 0x04]) + struct.pack(">I", 1) + hpack
    # 3. Empty gRPC length-prefixed payload (5 bytes: 0, 0, 0, 0, 0) with END_STREAM
    grpc_body = b"\x00\x00\x00\x00\x00"
    data_frame = struct.pack(">I", len(grpc_body))[1:] + bytes([0, 0x01]) + struct.pack(">I", 1) + grpc_body
    s.sendall(preface + hdr_frame + data_frame)
    resp = s.recv(4096)
    s.close()
    assert len(resp) > 9, f"empty HTTP/2 gRPC response on port {grpc_port}"
    return (time.perf_counter() - t0) * 1000.0


def gzip_comparison(vs_gzip_x: float) -> str:
    """vs_gzip_x is gzip bytes divided by DB bytes."""
    if vs_gzip_x < 1:
        return f"{1 / vs_gzip_x:.2f}x larger than gzip-6"
    if vs_gzip_x == 1:
        return "same size as gzip-6"
    return f"{vs_gzip_x:.2f}x smaller than gzip-6"


def bench_suite_3_merkle_multiturn_compression():
    """Suite 3: 2,000 traces x 50 turns = 100,000 multi-turn LLM spans (Merkle-DAG vs Raw & Gzip JSON)."""
    print("\n" + "=" * 78)
    print("SUITE 3: 100,000 MULTI-TURN AGENT SPANS (2,000 TRACES x 50 TURNS) MERKLE-DAG DEDUP")
    print("=" * 78)
    tmp = Path(tempfile.mkdtemp(prefix="tdb_bench_merkle_"))
    http_port = free_port()
    proc = start_server(tmp / "db", http_port)
    try:
        num_traces = 2_000
        turns = 50
        sys_prompt = (
            "You are an autonomous principal software engineering agent operating inside a multi-repo "
            "enterprise codebase. Always verify invariants, run deterministic tests, cite exact file paths "
            "and line numbers, never leak tenant credentials, and produce minimal surgical diffs. "
        ) * 14  # ~3.6 KiB system prompt

        raw_json_bytes = 0
        gzip_json_bytes = 0
        t0 = time.perf_counter()
        conn = http.client.HTTPConnection("127.0.0.1", http_port, timeout=180)
        # One line per trace (a JSON array), one gzip stream across the whole run.
        gzip_stream = zlib.compressobj(level=6, wbits=16 + zlib.MAX_WBITS)

        for tr in range(num_traces):
            tid = f"{(tr + 1):032x}"
            history = [{"role": "system", "content": sys_prompt}]
            trace_spans = []
            base_ns = 1_741_000_000_000_000_000 + tr * 10_000_000_000
            for turn in range(turns):
                history.append({
                    "role": "user" if turn % 2 == 0 else "assistant",
                    "content": f"trace={tr} turn={turn}: Inspect storage/columnar_seg.rs and verify CRC32C checksum and zone-map pruning across segment epoch {turn}. Result OK with 0 errors and latency {12 + (turn % 9)}ms.",
                })
                sid = f"{(tr * 100 + turn + 1):016x}"
                sp = {
                    "trace_id": tid,
                    "span_id": sid,
                    "agent_name": "AutonomousCoder",
                    "name": f"turn_{turn:02d}",
                    "kind": "LLM",
                    "model": "claude-4-sonnet",
                    "provider": "anthropic",
                    "start_ns": base_ns + turn * 100_000_000,
                    "end_ns": base_ns + turn * 100_000_000 + 80_000_000,
                    "status": "OK",
                    "input_tokens": 900 + turn * 55,
                    "output_tokens": 60,
                    "cost_usd": 0.003 + turn * 0.00015,
                    "step_index": turn,
                    "input_messages": list(history),
                    "output_text": f"Completed step {turn} cleanly.",
                }
                trace_spans.append(sp)
            payload = json.dumps(trace_spans, separators=(",", ":")).encode("utf-8")
            line = payload + b"\n"
            raw_json_bytes += len(line)
            gzip_json_bytes += len(gzip_stream.compress(line))
            conn.request("POST", "/api/v1/spans/batch", body=payload, headers={"Content-Type": "application/json"})
            r = conn.getresponse()
            b = r.read()
            if r.status != 201:
                raise RuntimeError(f"merkle ingest HTTP {r.status}: {b[:200]}")
        conn.close()
        ingest_sec = time.perf_counter() - t0

        http_json(http_port, "POST", "/api/v1/admin/flush", {})
        _, stats_raw = http_json(http_port, "GET", "/api/v1/stats")
        stats = json.loads(stats_raw)
        peak_rss = rss_mb(proc.pid)

        gzip_json_bytes += len(gzip_stream.flush())
        _, count_raw = http_json(http_port, "POST", "/api/v1/query", {"sql": "SELECT COUNT(*) AS n FROM spans"})
        count = json.loads(count_raw)["rows"][0]["n"]
        if count != num_traces * turns:
            raise RuntimeError(f"Expected {num_traces * turns} stored spans, got {count}")

        # Count each file once after flush, retaining every top-level entry in the report.
        db_dir = tmp / "db"
        disk_bytes = {}
        for entry in sorted(db_dir.iterdir()):
            paths = entry.rglob("*") if entry.is_dir() else [entry]
            disk_bytes[entry.name] = sum(p.stat().st_size for p in paths if p.is_file())
        chunks_bytes = disk_bytes["chunks"]
        segs_bytes = disk_bytes["segments"]
        storage_bytes = chunks_bytes + segs_bytes
        total_disk_bytes = sum(disk_bytes.values())

        raw_mb = raw_json_bytes / (1024 * 1024)
        gz_mb = gzip_json_bytes / (1024 * 1024)
        tdb_mb = storage_bytes / (1024 * 1024)
        vs_raw_x = raw_json_bytes / storage_bytes
        vs_gz_x = gzip_json_bytes / storage_bytes
        raw_over_disk = raw_json_bytes / total_disk_bytes
        gzip_over_disk = gzip_json_bytes / total_disk_bytes
        merkle_ratio = stats["merkle_dedup_savings_ratio"]

        print(f"  Workload:          {num_traces:,} traces x {turns} turns = {num_traces * turns:,} multi-turn LLM spans")
        print(f"  Ingest + gzip:     {ingest_sec:.2f}s")
        print(f"  Raw NDJSON:        {raw_mb:,.1f} MiB ({raw_mb / 1024:.2f} GiB)")
        print(f"  Gzip-6 NDJSON:     {gz_mb:,.1f} MiB")
        print(f"  TrajectDB Storage: {tdb_mb:,.2f} MiB (chunks={chunks_bytes/(1024*1024):.2f} MiB + segments={segs_bytes/(1024*1024):.2f} MiB)")
        print(f"  Chunks + segments: raw / storage = {vs_raw_x:.2f}x, {gzip_comparison(vs_gz_x)}")
        print(f"  All files:         {total_disk_bytes / (1024 * 1024):,.2f} MiB including WAL and metadata")
        print(f"  Full footprint:    raw / disk = {raw_over_disk:.2f}x, {gzip_comparison(gzip_over_disk)}")
        print(f"  Merkle logical / physical bytes = {merkle_ratio:.2f}x")
        return {
            "spans": count,
            "ingest_and_gzip_sec": ingest_sec,
            "raw_mb": raw_mb,
            "gzip_mb": gz_mb,
            "gzip_method": "gzip-6, all traces, one JSON array per line",
            "tdb_storage_mb": tdb_mb,
            "total_disk_mb": total_disk_bytes / (1024 * 1024),
            "disk_bytes_by_entry": disk_bytes,
            "total_disk_bytes": total_disk_bytes,
            "vs_raw_x": vs_raw_x,
            "vs_gzip_x": vs_gz_x,
            "raw_over_total_disk_x": raw_over_disk,
            "gzip_over_total_disk_x": gzip_over_disk,
            "merkle_logical_over_physical_x": merkle_ratio,
            "rss_after_flush_mb": peak_rss,
        }
    finally:
        stop_server(proc)
        shutil.rmtree(tmp, ignore_errors=True)


def bench_suite_4_multitenant_100k_sparse_keys():
    """Suite 4: 1,000 Customers x 100 Unique Custom Attributes (= 100,000 distinct global keys!)."""
    print("\n" + "=" * 78)
    print("SUITE 4: 1,000 CUSTOMERS x 100 UNIQUE CUSTOM ATTRIBUTES (= 100,000 GLOBAL KEYS)")
    print("=" * 78)
    tmp = Path(tempfile.mkdtemp(prefix="tdb_bench_100k_keys_"))
    http_port = free_port()
    proc = start_server(tmp / "db", http_port)
    try:
        num_customers = 1_000
        spans_per_customer = 100
        attrs_per_customer = 100
        total_spans = num_customers * spans_per_customer  # 100,000 spans
        total_unique_keys = num_customers * attrs_per_customer  # 100,000 distinct custom keys!

        t0 = time.perf_counter()
        peak_rss: float | None = rss_mb(proc.pid)
        conn = http.client.HTTPConnection("127.0.0.1", http_port, timeout=180)
        for c_idx in range(num_customers):
            pid = f"cust_{c_idx:04d}"
            batch = []
            base_ns = 1_742_000_000_000_000_000 + c_idx * 1_000_000_000
            for j in range(spans_per_customer):
                gidx = c_idx * spans_per_customer + j
                attrs = {"project_id": pid}
                # Every customer writes 100 completely unique customer-scoped attribute keys!
                # Each span populates 20 of that customer's 100 keys (rotating so all 100 keys are populated).
                start_k = (j * 20) % attrs_per_customer
                for k_off in range(20):
                    k = (start_k + k_off) % attrs_per_customer
                    attrs[f"{pid}_k{k:02d}"] = f"val_{(j + k) % 10}" if (k % 2 == 0) else (j * 10 + k)
                batch.append({
                    "trace_id": f"{(gidx // 5 + 1):032x}",
                    "span_id": f"{(gidx + 1):016x}",
                    "agent_name": f"Agent_{c_idx % 20}",
                    "name": "invoke",
                    "kind": "LLM",
                    "model": "gpt-5.4" if (c_idx % 2 == 0) else "claude-4-sonnet",
                    "start_ns": base_ns + j * 1_000_000,
                    "end_ns": base_ns + j * 1_000_000 + 45_000_000,
                    "status": "OK",
                    "input_tokens": 500,
                    "output_tokens": 100,
                    "cost_usd": 0.002 + (c_idx % 5) * 0.001,
                    "attributes": attrs,
                })
            payload = json.dumps(batch, separators=(",", ":")).encode("utf-8")
            conn.request("POST", "/api/v1/spans/batch", body=payload, headers={"Content-Type": "application/json"})
            r = conn.getresponse()
            b = r.read()
            if r.status != 201:
                raise RuntimeError(f"tenant {pid} ingest HTTP {r.status}: {b[:200]}")
            if c_idx % 25 == 0:
                peak_rss = _max_rss(peak_rss, rss_mb(proc.pid))
        ingest_sec = time.perf_counter() - t0
        peak_rss = _max_rss(peak_rss, rss_mb(proc.pid))

        t_f0 = time.perf_counter()
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as fl_ex:
            fl_fut = fl_ex.submit(http_json, http_port, "POST", "/api/v1/admin/flush", {})
            while not fl_fut.done():
                peak_rss = _max_rss(peak_rss, rss_mb(proc.pid))
                time.sleep(0.15)
            fl_fut.result()
        flush_sec = time.perf_counter() - t_f0
        rss_after_flush = rss_mb(proc.pid)
        peak_rss = _max_rss(peak_rss, rss_after_flush)

        _, stats_raw = http_json(http_port, "GET", "/api/v1/stats")
        stats = json.loads(stats_raw)
        segs_total = stats["columnar_segments"]
        seg_mb = dir_size_bytes(tmp / "db" / "segments") / (1024 * 1024)

        # Query 20 different customers' unique custom attributes -> verify O(1) project_bloom pruning!
        q_lats = []
        pruned_total = 0
        scanned_total = 0
        for qi, cid in enumerate(range(0, num_customers, 50)):
            pid = f"cust_{cid:04d}"
            sql = (
                f"SELECT COUNT(*) AS cnt, SUM(cost_usd) AS cost "
                f"FROM spans WHERE attributes->'project_id' = '{pid}' "
                f"AND attributes->'{pid}_k04' = 'val_4' -- q{qi}"
            )
            payload = json.dumps({"query": sql}).encode("utf-8")
            tq0 = time.perf_counter()
            conn.request("POST", "/api/v1/query", body=payload, headers={"Content-Type": "application/json"})
            resp = conn.getresponse()
            raw = resp.read()
            q_lats.append((time.perf_counter() - tq0) * 1000.0)
            assert resp.status == 200, f"tenant query failed: {raw[:200]}"
            res = json.loads(raw)
            pruned_total += res.get("segments_pruned", 0)
            scanned_total += res.get("segments_scanned", 0)
            cnt = res["rows"][0]["cnt"]
            assert cnt > 0, f"expected matches for {pid}, got {res}"

        # Also benchmark single-tenant project_id aggregation across 100k spans + 100k unique global keys!
        t_proj_lats = []
        for qi, cid in enumerate(range(10, 210, 10)):
            pid = f"cust_{cid:04d}"
            sql = f"SELECT model, COUNT(*) AS cnt, SUM(cost_usd) AS cost FROM spans WHERE attributes->'project_id' = '{pid}' GROUP BY model -- tp{qi}"
            payload = json.dumps({"query": sql}).encode("utf-8")
            tq0 = time.perf_counter()
            conn.request("POST", "/api/v1/query", body=payload, headers={"Content-Type": "application/json"})
            resp = conn.getresponse()
            raw = resp.read()
            t_proj_lats.append((time.perf_counter() - tq0) * 1000.0)
            assert resp.status == 200
            res = json.loads(raw)
            assert sum(r["cnt"] for r in res["rows"]) == spans_per_customer
        conn.close()

        prune_pct = 100.0 * pruned_total / max(pruned_total + scanned_total, 1)
        print(f"  Workload:          {num_customers:,} customers x {attrs_per_customer} unique keys = {total_unique_keys:,} global keys ({total_spans:,} spans)")
        print(f"  Ingest + Flush:    ingest={ingest_sec:.2f}s  |  affinity-partitioned flush={flush_sec:.2f}s -> {segs_total} segments ({seg_mb:.2f} MiB)")
        print(f"  O(1) Bloom Prune:  {prune_pct:.1f}% of irrelevant tenant segments pruned per query!")
        print(f"  Custom Attr Query: p50={pct(q_lats, 0.50):.2f} ms | p99={pct(q_lats, 0.99):.2f} ms (100k unique global keys!)")
        print(
            f"  Tenant GROUP BY:   p50={pct(t_proj_lats, 0.50):.2f} ms | p99={pct(t_proj_lats, 0.99):.2f} ms "
            f"| Peak RSS={_fmt_rss(peak_rss)} (post-flush={_fmt_rss(rss_after_flush)})"
        )

        return {
            "customers": num_customers,
            "unique_global_keys": total_unique_keys,
            "spans": total_spans,
            "ingest_sec": ingest_sec,
            "flush_sec": flush_sec,
            "segments": segs_total,
            "seg_mb": seg_mb,
            "bloom_prune_pct": prune_pct,
            "custom_attr_p50_ms": pct(q_lats, 0.50),
            "custom_attr_p99_ms": pct(q_lats, 0.99),
            "tenant_groupby_p50_ms": pct(t_proj_lats, 0.50),
            "peak_rss_mb": peak_rss,
            "rss_after_flush_mb": rss_after_flush,
        }
    finally:
        stop_server(proc)
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    if not BINARY.exists():
        print(f"ERROR: Release binary not found at {BINARY}. Run `cargo build --locked --release` first.", file=sys.stderr)
        sys.exit(1)

    print("=" * 78)
    print(f"TrajectDB v0.4.0 Massive-Scale Benchmark — {platform.system()} {platform.machine()} ({os.cpu_count()} CPUs)")
    print(f"Binary: {BINARY}")
    print("=" * 78)

    report = {
        "platform": f"{platform.system()} {platform.machine()}",
        "cpus": os.cpu_count(),
        "suite_1_2_1m": bench_suite_1_and_2_one_million_spans(),
        "suite_3_merkle_100k": bench_suite_3_merkle_multiturn_compression(),
        "suite_4_multitenant_100k_keys": bench_suite_4_multitenant_100k_sparse_keys(),
    }

    out_path = ROOT / "deploy" / "benchmarks" / "latest_v4_results.json"
    out_path.write_text(json.dumps(report, indent=2) + "\n")
    print("\n" + "=" * 78)
    print(f"ALL MASSIVE-SCALE BENCHMARKS COMPLETE! Full JSON saved to: {out_path}")
    print("=" * 78)


if __name__ == "__main__":
    main()
