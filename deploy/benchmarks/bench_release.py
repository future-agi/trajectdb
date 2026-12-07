#!/usr/bin/env python3
"""
Reproducible Release Benchmark Suite for TrajectDB v0.3.0
Runs against `./target/release/trajectdb` on loopback and measures 5 core frontier-lab workloads:
  1. High-throughput Keep-Alive Batch Span Ingest (10,000 spans)
  2. ClickHouse HTTP `INSERT INTO observations FORMAT JSONEachRow` (2,000 rows)
  3. 2,000-Attribute Wide-Trace Shredded Columnar Pushdown + `attribute_catalog`
  4. 50-Turn Multi-Agent Merkle-DAG Prefix Deduplication Savings Ratio
  5. Streaming Apache Parquet v2 (Zstd) Export Throughput
"""
import http.client
import json
import os
import platform
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.parse
import uuid


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_ready(port: int, timeout: float = 15.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=1.0)
            c.request("GET", "/healthz")
            r = c.getresponse()
            r.read()
            c.close()
            if r.status == 200:
                return
        except OSError:
            pass
        time.sleep(0.05)
    raise RuntimeError(f"trajectdb failed to become ready on port {port}")


def post_json(conn: http.client.HTTPConnection, path: str, payload: dict) -> tuple[int, dict]:
    body = json.dumps(payload).encode("utf-8")
    conn.request("POST", path, body=body, headers={"Content-Type": "application/json"})
    r = conn.getresponse()
    raw = r.read()
    return r.status, json.loads(raw.decode("utf-8"))


def main() -> None:
    bin_path = os.environ.get("TRAJECTDB_BIN", "./target/release/trajectdb")
    if not os.path.isfile(bin_path):
        print(f"ERROR: binary not found at {bin_path}; run `cargo build --release` first", file=sys.stderr)
        sys.exit(1)

    work_dir = tempfile.mkdtemp(prefix="trajectdb_bench_")
    port = free_port()
    proc = subprocess.Popen(
        [
            bin_path,
            "serve",
            "--data",
            work_dir,
            "--node-id",
            "bench-0",
            "--bind",
            f"127.0.0.1:{port}",
            "--workers",
            "16",
            "--rate-limit-rps",
            "100000",
            "--scrub-interval-secs",
            "0",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    try:
        wait_ready(port)
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=60.0)

        # ------------------------------------------------------------------
        # 1. Batch Span Ingest (10,000 spans = 100 batches x 100 spans)
        # ------------------------------------------------------------------
        batch_lat_ms = []
        t0 = time.perf_counter()
        for b in range(100):
            tid = uuid.uuid4().hex
            spans = [
                {
                    "trace_id": tid,
                    "name": f"agent.step.{i}",
                    "kind": "LLM" if i % 2 == 0 else "TOOL",
                    "model": "claude-4-sonnet" if i % 2 == 0 else "gpt-5",
                    "project_id": f"proj_{b % 4}",
                    "user_id": f"user_{b % 20}",
                    "conversation_id": f"conv_{b}",
                    "input_tokens": 800 + i * 5,
                    "output_tokens": 180 + i,
                    "cost_usd": 0.004 + (i % 5) * 0.001,
                    "duration_ms": 120.0 + i * 2.5,
                }
                for i in range(100)
            ]
            tb = time.perf_counter()
            st, _ = post_json(conn, "/api/v1/spans/batch", {"spans": spans})
            assert st in (200, 201), f"batch ingest status {st}"
            batch_lat_ms.append((time.perf_counter() - tb) * 1000.0)
        t_ingest = time.perf_counter() - t0
        ingest_rps = 10_000 / t_ingest
        batch_lat_ms.sort()
        p50_batch = statistics.median(batch_lat_ms)
        p99_batch = batch_lat_ms[int(0.99 * len(batch_lat_ms))]

        # ------------------------------------------------------------------
        # 2. ClickHouse HTTP `INSERT INTO observations FORMAT JSONEachRow` (2,000 rows)
        # ------------------------------------------------------------------
        ndjson_lines = []
        for i in range(2000):
            ndjson_lines.append(
                json.dumps(
                    {
                        "trace_id": uuid.uuid4().hex,
                        "id": uuid.uuid4().hex[:16],
                        "project_id": "proj_futureagi",
                        "environment": "production",
                        "observation_type": "GENERATION",
                        "model": "gpt-5",
                        "prompt_tokens": 600 + (i % 100),
                        "completion_tokens": 150,
                        "cost": 0.003,
                        "latency_ms": 210.0,
                    }
                )
            )
        ch_body = ("\n".join(ndjson_lines) + "\n").encode("utf-8")
        ch_q = urllib.parse.quote("INSERT INTO observations FORMAT JSONEachRow")
        t0 = time.perf_counter()
        conn.request("POST", f"/?query={ch_q}", body=ch_body, headers={"Content-Type": "text/plain"})
        r = conn.getresponse()
        r.read()
        assert r.status == 200, f"CH insert status {r.status}"
        t_ch = time.perf_counter() - t0
        ch_rps = 2000 / t_ch

        # ------------------------------------------------------------------
        # 3. 2,000-Attribute Wide Trace Shredded Columnar Pushdown
        # ------------------------------------------------------------------
        wide_spans = []
        for s_idx in range(100):
            attrs = {f"attr_num_{k:04d}": (s_idx * 17 + k) % 1000 for k in range(1000)}
            for k in range(1000):
                attrs[f"attr_str_{k:04d}"] = f"val_{(s_idx + k) % 50}"
            wide_spans.append(
                {
                    "trace_id": uuid.uuid4().hex,
                    "name": f"botx.wide.{s_idx}",
                    "kind": "AGENT",
                    "model": "botx-v2",
                    "project_id": "proj_wide",
                    "cost_usd": 0.02,
                    "attributes": attrs,
                }
            )
        t0 = time.perf_counter()
        st, _ = post_json(conn, "/api/v1/spans/batch", {"spans": wide_spans})
        assert st in (200, 201)
        st, _ = post_json(conn, "/api/v1/admin/flush", {})
        assert st == 200
        t_wide_flush = time.perf_counter() - t0

        # Uncached shredded predicate query (10 distinct thresholds -> zero query-cache hits!)
        wide_uncached_ms = []
        for i in range(10):
            t0 = time.perf_counter()
            st, res = post_json(
                conn,
                "/api/v1/query",
                {
                    "query": (
                        f"SELECT COUNT(*) AS cnt, AVG(cost_usd) AS avg_c "
                        f"FROM spans WHERE attributes->'attr_num_0042' > {500 + i}"
                    )
                },
            )
            assert st == 200 and res["rows"][0]["cnt"] > 0, f"wide query failed: {st} {res}"
            wide_uncached_ms.append((time.perf_counter() - t0) * 1000.0)
        wide_q_uncached_p50 = statistics.median(wide_uncached_ms)

        # Cached repeat latency (10 identical queries)
        wide_cached_ms = []
        for _ in range(10):
            t0 = time.perf_counter()
            st, res = post_json(
                conn,
                "/api/v1/query",
                {
                    "query": (
                        "SELECT COUNT(*) AS cnt, AVG(cost_usd) AS avg_c "
                        "FROM spans WHERE attributes->'attr_num_0042' > 500"
                    )
                },
            )
            assert st == 200 and res["rows"][0]["cnt"] > 0
            wide_cached_ms.append((time.perf_counter() - t0) * 1000.0)
        wide_q_cached_p50 = statistics.median(wide_cached_ms)

        t0 = time.perf_counter()
        st, cat_res = post_json(
            conn,
            "/api/v1/query",
            {"query": "SELECT COUNT(*) AS keys FROM attribute_catalog"},
        )
        assert st == 200
        cat_ms = (time.perf_counter() - t0) * 1000.0
        cat_keys = cat_res["rows"][0]["keys"]

        # ------------------------------------------------------------------
        # 4. 50-Turn Agentic Merkle-DAG Prefix Deduplication
        # ------------------------------------------------------------------
        merkle_tid = uuid.uuid4().hex
        sys_prompt = "You are a Frontier AI Software Engineering Agent. " * 60  # ~3 KB system prompt
        msgs = [{"role": "system", "content": sys_prompt}]
        merkle_spans = []
        for turn in range(50):
            msgs.append({"role": "user", "content": f"Turn {turn}: analyze subsystem {turn} and run tests." * 4})
            msgs.append({"role": "assistant", "content": f"Turn {turn} reasoning and tool call plan." * 6})
            merkle_spans.append(
                {
                    "trace_id": merkle_tid,
                    "name": f"agent.turn.{turn}",
                    "kind": "LLM",
                    "model": "claude-4-sonnet",
                    "project_id": "proj_merkle",
                    "input_messages": list(msgs),
                    "output_text": f"Turn {turn} final answer.",
                    "input_tokens": 500 * (turn + 1),
                    "output_tokens": 200,
                }
            )
        st, _ = post_json(conn, "/api/v1/spans/batch", {"spans": merkle_spans})
        assert st in (200, 201)
        st, _ = post_json(conn, "/api/v1/admin/flush", {})
        assert st == 200
        conn.request("GET", "/api/v1/stats")
        r = conn.getresponse()
        stats = json.loads(r.read().decode("utf-8"))

        # ------------------------------------------------------------------
        # 5. Streaming Apache Parquet v2 (Zstd) Export of all 12,150 spans
        # ------------------------------------------------------------------
        t0 = time.perf_counter()
        pq_req = json.dumps({"sql": "SELECT trace_id, span_id, kind, model, input_tokens, output_tokens, cost_usd FROM spans"}).encode()
        conn.request("POST", "/api/v1/export/parquet", body=pq_req, headers={"Content-Type": "application/json"})
        r = conn.getresponse()
        pq_bytes = r.read()
        t_pq = time.perf_counter() - t0
        assert r.status == 200 and pq_bytes[:4] == b"PAR1" and pq_bytes[-4:] == b"PAR1"

        conn.close()

        summary = {
            "host": f"{platform.system()} {platform.machine()} ({os.cpu_count()} cores)",
            "total_spans_indexed": stats["total_spans"],
            "batch_ingest_10k": {
                "elapsed_s": round(t_ingest, 3),
                "spans_per_sec": round(ingest_rps, 1),
                "batch100_p50_ms": round(p50_batch, 2),
                "batch100_p99_ms": round(p99_batch, 2),
            },
            "clickhouse_jsoneachrow_2k": {
                "elapsed_s": round(t_ch, 3),
                "rows_per_sec": round(ch_rps, 1),
            },
            "wide_2000_attrs": {
                "ingest_and_flush_100x2000_s": round(t_wide_flush, 3),
                "shredded_predicate_uncached_p50_ms": round(wide_q_uncached_p50, 2),
                "shredded_predicate_cached_p50_ms": round(wide_q_cached_p50, 2),
                "attribute_catalog_keys": cat_keys,
                "attribute_catalog_query_ms": round(cat_ms, 2),
            },
            "merkle_50_turn_dedup": {
                "logical_bytes": stats["merkle_logical_bytes"],
                "physical_bytes": stats["merkle_physical_bytes"],
                "savings_ratio_x": round(stats["merkle_dedup_savings_ratio"], 2),
                "dedup_message_refs": stats["merkle_dedup_message_refs"],
            },
            "parquet_zstd_v2_export": {
                "rows_exported": stats["total_spans"],
                "parquet_bytes": len(pq_bytes),
                "elapsed_ms": round(t_pq * 1000.0, 2),
                "rows_per_sec": round(stats["total_spans"] / t_pq, 1),
            },
        }
        print(json.dumps(summary, indent=2))
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
