#!/usr/bin/env python3
"""
Multi-Node Scale Benchmark Harness for TrajectDB v0.3.0
Runs locally against a live 3-shard + Coordinator cluster OR targets any live EKS/GKE/AKS
Coordinator endpoint via `--url https://trajectdb.prod.example.com --api-key $KEY --spans 100000000`.
"""
import argparse
import concurrent.futures
import http.client
import json
import os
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


def worker_ingest(url: str, api_key: str, worker_id: int, batches: int, batch_size: int, wide_attrs: int):
    parsed = urllib.parse.urlparse(url)
    is_tls = parsed.scheme == "https"
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if is_tls else 80)
    conn = (
        http.client.HTTPSConnection(host, port, timeout=60)
        if is_tls
        else http.client.HTTPConnection(host, port, timeout=60)
    )
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    lat_ms = []
    sent = 0
    for b in range(batches):
        tid = uuid.uuid4().hex
        spans = []
        for j in range(batch_size):
            attrs = {"project_id": f"proj_{(worker_id + b) % 8}", "tenant.region": "us-east" if j % 2 == 0 else "eu-central"}
            for k in range(wide_attrs):
                attrs[f"metric_{k:04d}"] = (b * 13 + j + k) % 1000
            spans.append({
                "trace_id": tid,
                "name": f"scale.step.{j}",
                "kind": "LLM" if j % 2 == 0 else "MCP",
                "model": "claude-4-sonnet" if j % 2 == 0 else "gpt-5",
                "input_tokens": 600 + j * 4,
                "output_tokens": 140 + j,
                "cost_usd": 0.005,
                "duration_ms": 110.0 + j,
                "attributes": attrs,
            })
        body = json.dumps({"spans": spans}).encode("utf-8")
        h = dict(headers)
        h["Idempotency-Key"] = f"scale-w{worker_id}-b{b}-{uuid.uuid4().hex[:8]}"
        t0 = time.perf_counter()
        conn.request("POST", "/api/v1/spans/batch", body=body, headers=h)
        resp = conn.getresponse()
        resp.read()
        assert resp.status in (200, 201), f"ingest HTTP {resp.status}"
        lat_ms.append((time.perf_counter() - t0) * 1000.0)
        sent += len(spans)
    conn.close()
    return sent, lat_ms


def main():
    ap = argparse.ArgumentParser(description="TrajectDB Multi-Node Scale Benchmark")
    ap.add_argument("--url", default="", help="Target Coordinator URL (if omitted, spawns a local 3-shard cluster)")
    ap.add_argument("--api-key", default=os.environ.get("TRAJECTDB_API_KEY", ""))
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--spans", type=int, default=40_000, help="Total spans to ingest (set 100000000+ on EKS/GKE)")
    ap.add_argument("--batch-size", type=int, default=100)
    ap.add_argument("--wide-attrs", type=int, default=20)
    args = ap.parse_args()

    procs = []
    work_dir = None
    target_url = args.url

    try:
        if not target_url:
            bin_path = os.environ.get("TRAJECTDB_BIN", "./target/release/trajectdb")
            work_dir = tempfile.mkdtemp(prefix="tdb_scale_")
            ports = [free_port() for _ in range(4)]
            for idx in range(3):
                os.makedirs(os.path.join(work_dir, f"s{idx}"), exist_ok=True)
                procs.append(subprocess.Popen([
                    bin_path, "serve", "--data", os.path.join(work_dir, f"s{idx}"),
                    "--node-id", f"scale-{idx}", "--bind", f"127.0.0.1:{ports[idx]}",
                    "--workers", "16", "--rate-limit-rps", "200000", "--scrub-interval-secs", "0",
                ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
            shards_spec = ",".join(f"{i}=http://127.0.0.1:{ports[i]}" for i in range(3))
            procs.append(subprocess.Popen([
                bin_path, "coordinator", "--bind", f"127.0.0.1:{ports[3]}",
                "--workers", "32", "--shards", shards_spec,
            ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
            target_url = f"http://127.0.0.1:{ports[3]}"
            for _ in range(60):
                try:
                    c = http.client.HTTPConnection("127.0.0.1", ports[3], timeout=1)
                    c.request("GET", "/healthz")
                    if c.getresponse().status == 200:
                        c.close()
                        break
                except OSError:
                    time.sleep(0.05)

        total_batches = max(1, args.spans // args.batch_size)
        per_worker = max(1, total_batches // args.workers)
        t0 = time.perf_counter()
        all_lat = []
        total_sent = 0
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
            futs = [
                ex.submit(worker_ingest, target_url, args.api_key, w, per_worker, args.batch_size, args.wide_attrs)
                for w in range(args.workers)
            ]
            for f in futs:
                s, lats = f.result()
                total_sent += s
                all_lat.extend(lats)
        elapsed = time.perf_counter() - t0
        all_lat.sort()
        print(json.dumps({
            "target": target_url,
            "workers": args.workers,
            "spans_ingested": total_sent,
            "wide_attrs_per_span": args.wide_attrs,
            "elapsed_s": round(elapsed, 3),
            "aggregate_spans_per_sec": round(total_sent / elapsed, 1),
            "batch_p50_ms": round(statistics.median(all_lat), 2),
            "batch_p99_ms": round(all_lat[int(0.99 * len(all_lat))], 2),
        }, indent=2))
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            try: p.wait(timeout=5)
            except subprocess.TimeoutExpired: p.kill()
        if work_dir:
            shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
