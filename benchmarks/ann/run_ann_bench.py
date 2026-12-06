#!/usr/bin/env python3
"""Reproducible Multi-Tenant ANN Vector Benchmark Runner (TrajectDB `.tivf` vs Baselines).

Compiles and runs `examples/bench_ann_1m.rs` on a deterministic clustered multi-tenant
embedding workload (64 semantic clusters, unit-normalized embeddings, exact SIMD brute-force
ground truth for both unfiltered and per-tenant filtered Top-K), optionally benchmarks
available in-process (`numpy`, `hnswlib`, `faiss`) and external (`--qdrant-url`, `--pg-dsn`)
baselines on the exact same bit-for-bit dataset and ground truth, prints a Markdown summary
table, and writes structured JSON.

Examples:
  python3 benchmarks/ann/run_ann_bench.py --vectors 50000 --dim 384 --queries 50
  python3 benchmarks/ann/run_ann_bench.py --vectors 1000000 --dim 384 --queries 200 --nprobes 8,16,32,64 --out-json ann_1m.json
  python3 benchmarks/ann/run_ann_bench.py --vectors 100000 --qdrant-url http://127.0.0.1:6333 --out-json ann_qdrant.json
"""

from __future__ import annotations

import argparse
import array
import importlib.util
import json
import math
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any


REPO_ROOT = Path(__file__).resolve().parents[2]


def percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    idx = int(round((len(s) - 1) * p))
    return s[max(0, min(len(s) - 1, idx))]


def module_available(name: str) -> bool:
    return importlib.util.find_spec(name) is not None


def detect_cargo() -> str:
    cargo = shutil.which("cargo")
    if cargo:
        return cargo
    for candidate in (
        Path.home() / ".cargo" / "bin" / "cargo",
        *sorted((Path.home() / ".rustup" / "toolchains").glob("stable-*/bin/cargo")),
    ):
        if candidate.exists():
            return str(candidate)
    raise RuntimeError("cargo binary not found on PATH; pass --bench-bin or add cargo to PATH")


def ensure_bench_binary(bench_bin: str | None) -> Path:
    if bench_bin:
        p = Path(bench_bin).resolve()
        if not p.exists():
            raise FileNotFoundError(f"specified --bench-bin does not exist: {p}")
        return p
    cargo = detect_cargo()
    cmd = [cargo, "build", "--locked", "--release", "--example", "bench_ann_1m"]
    env = os.environ.copy()
    cargo_dir = str(Path(cargo).parent)
    env["PATH"] = f"{cargo_dir}:{env.get('PATH', '')}"
    print(f"[ann-bench] building bench_ann_1m: {' '.join(cmd)}", file=sys.stderr)
    subprocess.run(cmd, cwd=str(REPO_ROOT), env=env, check=True)
    built = REPO_ROOT / "target" / "release" / "examples" / "bench_ann_1m"
    if not built.exists():
        raise FileNotFoundError(f"expected compiled benchmark binary at {built}")
    return built


def load_exported_dataset(export_dir: Path) -> dict[str, Any]:
    meta = json.loads((export_dir / "meta.json").read_text())
    n = int(meta["vectors"])
    dim = int(meta["dim"])
    q = int(meta["queries"])
    top_k = int(meta["top_k"])

    if module_available("numpy"):
        import numpy as np

        vectors = np.fromfile(export_dir / "vectors.f32", dtype=np.float32).reshape(n, dim)
        tenants = np.fromfile(export_dir / "tenants.u32", dtype=np.uint32)
        queries = np.fromfile(export_dir / "queries.f32", dtype=np.float32).reshape(q, dim)
        query_tenants = np.fromfile(export_dir / "query_tenants.u32", dtype=np.uint32)
        gt_unfiltered = np.fromfile(export_dir / "gt_unfiltered.u32", dtype=np.uint32).reshape(q, top_k)
        gt_filtered = np.fromfile(export_dir / "gt_filtered.u32", dtype=np.uint32).reshape(q, top_k)
        return {
            "meta": meta,
            "is_numpy": True,
            "vectors": vectors,
            "tenants": tenants,
            "queries": queries,
            "query_tenants": query_tenants,
            "gt_unfiltered": gt_unfiltered,
            "gt_filtered": gt_filtered,
        }

    def read_f32_rows(path: Path, rows: int, cols: int) -> list[list[float]]:
        arr = array.array("f")
        with path.open("rb") as f:
            arr.frombytes(f.read())
        return [list(arr[i * cols : (i + 1) * cols]) for i in range(rows)]

    def read_u32_vec(path: Path) -> list[int]:
        arr = array.array("I")
        with path.open("rb") as f:
            arr.frombytes(f.read())
        return list(arr)

    gt_u_flat = read_u32_vec(export_dir / "gt_unfiltered.u32")
    gt_f_flat = read_u32_vec(export_dir / "gt_filtered.u32")
    return {
        "meta": meta,
        "is_numpy": False,
        "vectors": read_f32_rows(export_dir / "vectors.f32", n, dim),
        "tenants": read_u32_vec(export_dir / "tenants.u32"),
        "queries": read_f32_rows(export_dir / "queries.f32", q, dim),
        "query_tenants": read_u32_vec(export_dir / "query_tenants.u32"),
        "gt_unfiltered": [gt_u_flat[i * top_k : (i + 1) * top_k] for i in range(q)],
        "gt_filtered": [gt_f_flat[i * top_k : (i + 1) * top_k] for i in range(q)],
    }


def compute_recall(pred_rows: list[list[int]], gt_rows: Any) -> float:
    hits = 0
    denom = 0
    for pred, gt in zip(pred_rows, gt_rows):
        gt_set = set(int(x) for x in gt)
        denom += len(gt_set)
        for pid in pred:
            if int(pid) in gt_set:
                hits += 1
    return hits / denom if denom > 0 else 1.0


def run_numpy_baseline(ds: dict[str, Any]) -> dict[str, Any]:
    import numpy as np

    vectors = ds["vectors"]
    queries = ds["queries"]
    gt_u = ds["gt_unfiltered"]
    top_k = int(ds["meta"]["top_k"])
    qn = queries.shape[0]
    timed_q = min(qn, 64)

    # Warm-up
    _ = vectors @ queries[0]

    lat_ms: list[float] = []
    preds: list[list[int]] = []
    t_total = time.perf_counter()
    for qi in range(timed_q):
        t0 = time.perf_counter()
        sims = vectors @ queries[qi]
        top_idx = np.argpartition(-sims, top_k - 1)[:top_k]
        top_idx = top_idx[np.argsort(-sims[top_idx])]
        lat_ms.append((time.perf_counter() - t0) * 1000.0)
        preds.append([int(x) for x in top_idx])
    elapsed = max(time.perf_counter() - t_total, 1e-9)

    recall = compute_recall(preds, gt_u[:timed_q])
    return {
        "engine": "NumPy Flat (BLAS)",
        "mode": "unfiltered",
        "recall_at_k": recall,
        "single_thread_p50_ms": percentile(lat_ms, 0.50),
        "single_thread_p95_ms": percentile(lat_ms, 0.95),
        "single_thread_qps": timed_q / elapsed,
        "multi_thread_qps": None,
        "ram_bytes": int(vectors.nbytes),
        "disk_bytes": None,
        "cross_tenant_leaks": 0,
    }


def run_hnswlib_baseline(ds: dict[str, Any], threads: int) -> list[dict[str, Any]]:
    import hnswlib

    vectors = ds["vectors"]
    tenants = ds["tenants"]
    queries = ds["queries"]
    query_tenants = ds["query_tenants"]
    gt_u = ds["gt_unfiltered"]
    gt_f = ds["gt_filtered"]
    n, dim = vectors.shape
    top_k = int(ds["meta"]["top_k"])
    qn = queries.shape[0]

    m = 16
    ef_c = 200
    index = hnswlib.Index(space="cosine", dim=dim)
    index.init_index(max_elements=n, ef_construction=ef_c, M=m, random_seed=42)
    index.set_num_threads(threads)

    t0 = time.perf_counter()
    index.add_items(vectors, list(range(n)), num_threads=threads)
    build_secs = max(time.perf_counter() - t0, 1e-9)

    # Approximate in-memory footprint: f32 vectors + HNSW graph links (~(M*2*4 + 64) B/node).
    est_ram_bytes = int(n * (dim * 4 + m * 2 * 4 + 64))
    results: list[dict[str, Any]] = []

    for ef in (32, 64, 128):
        index.set_ef(ef)
        # Unfiltered 1T
        index.set_num_threads(1)
        lat_ms: list[float] = []
        preds: list[list[int]] = []
        t_st = time.perf_counter()
        for qi in range(qn):
            qs = time.perf_counter()
            labels, _ = index.knn_query(queries[qi], k=top_k, num_threads=1)
            lat_ms.append((time.perf_counter() - qs) * 1000.0)
            preds.append([int(x) for x in labels[0]])
        st_secs = max(time.perf_counter() - t_st, 1e-9)

        # Unfiltered MT
        index.set_num_threads(threads)
        mt_done = 0
        t_mt = time.perf_counter()
        while True:
            _labels, _ = index.knn_query(queries, k=top_k, num_threads=threads)
            mt_done += qn
            if time.perf_counter() - t_mt >= 0.35 or mt_done >= qn * 8:
                break
        mt_secs = max(time.perf_counter() - t_mt, 1e-9)

        results.append(
            {
                "engine": f"hnswlib HNSW (M={m}, ef={ef})",
                "mode": "unfiltered",
                "build_secs": build_secs,
                "build_vectors_per_sec": n / build_secs,
                "recall_at_k": compute_recall(preds, gt_u),
                "single_thread_p50_ms": percentile(lat_ms, 0.50),
                "single_thread_p95_ms": percentile(lat_ms, 0.95),
                "single_thread_qps": qn / st_secs,
                "multi_thread_qps": mt_done / mt_secs,
                "ram_bytes": est_ram_bytes,
                "disk_bytes": None,
                "cross_tenant_leaks": 0,
            }
        )

        # Tenant-filtered 1T (if supported by installed hnswlib version)
        try:
            f_lat_ms: list[float] = []
            f_preds: list[list[int]] = []
            leaks = 0
            t_fst = time.perf_counter()
            for qi in range(qn):
                target_t = int(query_tenants[qi])
                qs = time.perf_counter()
                labels, _ = index.knn_query(
                    queries[qi],
                    k=top_k,
                    num_threads=1,
                    filter=lambda label, tt=target_t: int(tenants[label]) == tt,
                )
                f_lat_ms.append((time.perf_counter() - qs) * 1000.0)
                row = [int(x) for x in labels[0]]
                for pid in row:
                    if int(tenants[pid]) != target_t:
                        leaks += 1
                f_preds.append(row)
            fst_secs = max(time.perf_counter() - t_fst, 1e-9)
            results.append(
                {
                    "engine": f"hnswlib HNSW Filter (ef={ef})",
                    "mode": "tenant_filtered",
                    "build_secs": build_secs,
                    "recall_at_k": compute_recall(f_preds, gt_f),
                    "single_thread_p50_ms": percentile(f_lat_ms, 0.50),
                    "single_thread_p95_ms": percentile(f_lat_ms, 0.95),
                    "single_thread_qps": qn / fst_secs,
                    "multi_thread_qps": None,
                    "ram_bytes": est_ram_bytes,
                    "disk_bytes": None,
                    "cross_tenant_leaks": leaks,
                }
            )
        except TypeError:
            pass

    return results


def run_faiss_baseline(ds: dict[str, Any], threads: int) -> list[dict[str, Any]]:
    import faiss

    vectors = ds["vectors"]
    queries = ds["queries"]
    gt_u = ds["gt_unfiltered"]
    n, dim = vectors.shape
    top_k = int(ds["meta"]["top_k"])
    qn = queries.shape[0]

    faiss.omp_set_num_threads(threads)
    m = 32
    idx = faiss.IndexHNSWFlat(dim, m, faiss.METRIC_INNER_PRODUCT)
    idx.hnsw.efConstruction = 128

    t0 = time.perf_counter()
    idx.add(vectors)
    build_secs = max(time.perf_counter() - t0, 1e-9)
    est_ram_bytes = int(n * (dim * 4 + m * 2 * 4 + 32))

    results: list[dict[str, Any]] = []
    for ef in (32, 64, 128):
        idx.hnsw.efSearch = ef
        faiss.omp_set_num_threads(1)
        lat_ms: list[float] = []
        preds: list[list[int]] = []
        t_st = time.perf_counter()
        for qi in range(qn):
            qs = time.perf_counter()
            _, labels = idx.search(queries[qi : qi + 1], top_k)
            lat_ms.append((time.perf_counter() - qs) * 1000.0)
            preds.append([int(x) for x in labels[0] if int(x) >= 0])
        st_secs = max(time.perf_counter() - t_st, 1e-9)

        faiss.omp_set_num_threads(threads)
        mt_done = 0
        t_mt = time.perf_counter()
        while True:
            idx.search(queries, top_k)
            mt_done += qn
            if time.perf_counter() - t_mt >= 0.35 or mt_done >= qn * 8:
                break
        mt_secs = max(time.perf_counter() - t_mt, 1e-9)

        results.append(
            {
                "engine": f"FAISS HNSWFlat (M={m}, ef={ef})",
                "mode": "unfiltered",
                "build_secs": build_secs,
                "build_vectors_per_sec": n / build_secs,
                "recall_at_k": compute_recall(preds, gt_u),
                "single_thread_p50_ms": percentile(lat_ms, 0.50),
                "single_thread_p95_ms": percentile(lat_ms, 0.95),
                "single_thread_qps": qn / st_secs,
                "multi_thread_qps": mt_done / mt_secs,
                "ram_bytes": est_ram_bytes,
                "disk_bytes": None,
                "cross_tenant_leaks": 0,
            }
        )
    return results


def _http_json(url: str, method: str, payload: dict[str, Any] | None = None) -> Any:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers={"Content-Type": "application/json"} if data is not None else {},
    )
    with urllib.request.urlopen(req, timeout=120) as resp:
        return json.loads(resp.read().decode("utf-8"))


def run_qdrant_baseline(ds: dict[str, Any], qdrant_url: str) -> list[dict[str, Any]]:
    base = qdrant_url.rstrip("/")
    coll = f"trajectdb_ann_bench_{os.getpid()}"
    vectors = ds["vectors"]
    tenants = ds["tenants"]
    queries = ds["queries"]
    query_tenants = ds["query_tenants"]
    gt_u = ds["gt_unfiltered"]
    gt_f = ds["gt_filtered"]
    n = int(ds["meta"]["vectors"])
    dim = int(ds["meta"]["dim"])
    qn = int(ds["meta"]["queries"])
    top_k = int(ds["meta"]["top_k"])

    # Clean up if leftover, then create collection + payload index on tenant_id.
    try:
        _http_json(f"{base}/collections/{coll}", "DELETE")
    except urllib.error.HTTPError:
        pass

    _http_json(
        f"{base}/collections/{coll}",
        "PUT",
        {"vectors": {"size": dim, "distance": "Cosine"}},
    )
    _http_json(
        f"{base}/collections/{coll}/index?wait=true",
        "PUT",
        {"field_name": "tenant_id", "field_schema": "integer"},
    )

    t_build = time.perf_counter()
    batch_sz = 500
    for start in range(0, n, batch_sz):
        end = min(n, start + batch_sz)
        points = []
        for idx in range(start, end):
            vec = vectors[idx].tolist() if ds["is_numpy"] else vectors[idx]
            points.append(
                {
                    "id": idx,
                    "vector": vec,
                    "payload": {"tenant_id": int(tenants[idx])},
                }
            )
        _http_json(f"{base}/collections/{coll}/points?wait=true", "PUT", {"points": points})
    build_secs = max(time.perf_counter() - t_build, 1e-9)

    results: list[dict[str, Any]] = []
    try:
        for mode, filtered in (("unfiltered", False), ("tenant_filtered", True)):
            lat_ms: list[float] = []
            preds: list[list[int]] = []
            leaks = 0
            t0 = time.perf_counter()
            for qi in range(qn):
                qvec = queries[qi].tolist() if ds["is_numpy"] else queries[qi]
                body: dict[str, Any] = {"vector": qvec, "limit": top_k, "with_payload": False}
                target_t = int(query_tenants[qi])
                if filtered:
                    body["filter"] = {
                        "must": [{"key": "tenant_id", "match": {"value": target_t}}]
                    }
                qs = time.perf_counter()
                resp = _http_json(f"{base}/collections/{coll}/points/search", "POST", body)
                lat_ms.append((time.perf_counter() - qs) * 1000.0)
                row = [int(hit["id"]) for hit in resp.get("result", [])]
                if filtered:
                    for pid in row:
                        if int(tenants[pid]) != target_t:
                            leaks += 1
                preds.append(row)
            secs = max(time.perf_counter() - t0, 1e-9)
            gt = gt_f if filtered else gt_u
            results.append(
                {
                    "engine": f"Qdrant HNSW ({'Filtered' if filtered else 'Unfiltered'})",
                    "mode": mode,
                    "build_secs": build_secs,
                    "build_vectors_per_sec": n / build_secs,
                    "recall_at_k": compute_recall(preds, gt),
                    "single_thread_p50_ms": percentile(lat_ms, 0.50),
                    "single_thread_p95_ms": percentile(lat_ms, 0.95),
                    "single_thread_qps": qn / secs,
                    "multi_thread_qps": None,
                    "ram_bytes": None,
                    "disk_bytes": None,
                    "cross_tenant_leaks": leaks,
                }
            )
    finally:
        try:
            _http_json(f"{base}/collections/{coll}", "DELETE")
        except Exception:
            pass
    return results


def run_pgvector_baseline(ds: dict[str, Any], pg_dsn: str) -> list[dict[str, Any]]:
    driver = None
    if module_available("psycopg"):
        import psycopg as driver  # type: ignore[no-redef]
    elif module_available("psycopg2"):
        import psycopg2 as driver  # type: ignore[no-redef]
    else:
        raise RuntimeError("--pg-dsn requires `psycopg` or `psycopg2` to be installed")

    vectors = ds["vectors"]
    tenants = ds["tenants"]
    queries = ds["queries"]
    query_tenants = ds["query_tenants"]
    gt_u = ds["gt_unfiltered"]
    gt_f = ds["gt_filtered"]
    n = int(ds["meta"]["vectors"])
    dim = int(ds["meta"]["dim"])
    qn = int(ds["meta"]["queries"])
    top_k = int(ds["meta"]["top_k"])
    tbl = f"trajectdb_ann_bench_{os.getpid()}"

    conn = driver.connect(pg_dsn)
    conn.autocommit = True
    cur = conn.cursor()
    try:
        cur.execute("CREATE EXTENSION IF NOT EXISTS vector")
        cur.execute(f"DROP TABLE IF EXISTS {tbl}")
        cur.execute(
            f"CREATE TABLE {tbl} (id INT PRIMARY KEY, tenant_id INT NOT NULL, emb vector({dim}))"
        )
        t_build = time.perf_counter()
        batch_sz = 500
        for start in range(0, n, batch_sz):
            end = min(n, start + batch_sz)
            rows = []
            for idx in range(start, end):
                v = vectors[idx].tolist() if ds["is_numpy"] else vectors[idx]
                v_lit = "[" + ",".join(f"{x:.7g}" for x in v) + "]"
                rows.append((idx, int(tenants[idx]), v_lit))
            cur.executemany(
                f"INSERT INTO {tbl} (id, tenant_id, emb) VALUES (%s, %s, %s::vector)",
                rows,
            )
        cur.execute(f"CREATE INDEX ON {tbl} (tenant_id)")
        cur.execute(f"CREATE INDEX ON {tbl} USING hnsw (emb vector_cosine_ops)")
        build_secs = max(time.perf_counter() - t_build, 1e-9)

        results: list[dict[str, Any]] = []
        for mode, filtered in (("unfiltered", False), ("tenant_filtered", True)):
            lat_ms: list[float] = []
            preds: list[list[int]] = []
            leaks = 0
            t0 = time.perf_counter()
            for qi in range(qn):
                qvec = queries[qi].tolist() if ds["is_numpy"] else queries[qi]
                q_lit = "[" + ",".join(f"{x:.7g}" for x in qvec) + "]"
                target_t = int(query_tenants[qi])
                qs = time.perf_counter()
                if filtered:
                    cur.execute(
                        f"SELECT id FROM {tbl} WHERE tenant_id = %s ORDER BY emb <=> %s::vector LIMIT %s",
                        (target_t, q_lit, top_k),
                    )
                else:
                    cur.execute(
                        f"SELECT id FROM {tbl} ORDER BY emb <=> %s::vector LIMIT %s",
                        (q_lit, top_k),
                    )
                rows = cur.fetchall()
                lat_ms.append((time.perf_counter() - qs) * 1000.0)
                row = [int(r[0]) for r in rows]
                if filtered:
                    for pid in row:
                        if int(tenants[pid]) != target_t:
                            leaks += 1
                preds.append(row)
            secs = max(time.perf_counter() - t0, 1e-9)
            gt = gt_f if filtered else gt_u
            results.append(
                {
                    "engine": f"pgvector HNSW ({'Filtered' if filtered else 'Unfiltered'})",
                    "mode": mode,
                    "build_secs": build_secs,
                    "build_vectors_per_sec": n / build_secs,
                    "recall_at_k": compute_recall(preds, gt),
                    "single_thread_p50_ms": percentile(lat_ms, 0.50),
                    "single_thread_p95_ms": percentile(lat_ms, 0.95),
                    "single_thread_qps": qn / secs,
                    "multi_thread_qps": None,
                    "ram_bytes": None,
                    "disk_bytes": None,
                    "cross_tenant_leaks": leaks,
                }
            )
        return results
    finally:
        try:
            cur.execute(f"DROP TABLE IF EXISTS {tbl}")
        except Exception:
            pass
        cur.close()
        conn.close()


def fmt_opt(val: float | None, spec: str) -> str:
    if val is None or (isinstance(val, float) and not math.isfinite(val)):
        return "-"
    return format(val, spec)


def render_markdown_report(tdb: dict[str, Any], baselines: list[dict[str, Any]]) -> str:
    cfg = tdb["config"]
    bld = tdb["build"]
    fp = tdb["footprint"]
    bf = tdb["bruteforce_baseline"]
    mib = 1024.0 * 1024.0

    raw_mib = fp["raw_f32_bytes"] / mib
    disk_mib = fp["tivf_file_bytes"] / mib
    rq_mib = fp["rabitq_bytes_on_disk"] / mib
    idx_ram_mib = fp["index_ram_bytes"] / mib
    work_ram_mib = fp["working_ram_bytes"] / mib
    top_k = cfg["top_k"]

    lines: list[str] = []
    lines.append(f"## TrajectDB `.tivf` ANN Benchmark Summary ({cfg['vectors']:,} × {cfg['dim']}d, {cfg['tenants']} Tenants)")
    lines.append("")
    lines.append(
        f"- **Hardware SIMD ISA:** `{cfg['simd_isa']}` | **Threads:** `{cfg['threads']}` | "
        f"**Clusters (`nlist`):** `{cfg['nlist']}` | **Queries:** `{cfg['queries']}` | **Exact TV01 Rerank:** `{cfg['store_exact_f32']}`"
    )
    lines.append(
        f"- **Build Throughput:** `{bld['build_secs']:.2f}s` (`{bld['build_vectors_per_sec']:,.0f}` vectors/sec)"
    )
    lines.append(
        f"- **Memory & Disk Footprint:** Raw `f32` = `{raw_mib:.2f} MiB` | "
        f"`.tivf` Disk = `{disk_mib:.2f} MiB` (`{fp['disk_compression_ratio']:.2f}x` ratio; Stage-1 RaBitQ = `{rq_mib:.2f} MiB`, `{fp['rabitq_compression_ratio']:.1f}x` compression) | "
        f"Index Structural RAM = `{idx_ram_mib:.3f} MiB` (`{fp['ram_reduction_ratio']:.1f}x` RAM reduction) | "
        f"Working-Set RAM (index + block cache) = `{work_ram_mib:.2f} MiB` (`{fp['working_ram_reduction_ratio']:.2f}x` reduction)"
    )
    lines.append("")
    lines.append(
        f"| Engine / Configuration | Recall@{top_k} | 1T P50 (ms) | 1T P95 (ms) | 1T QPS | MT QPS | RAM (MiB) | Disk (MiB) | Tenant Leaks |"
    )
    lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|")

    lines.append(
        f"| Exact Brute-Force (Rust SIMD) | 1.0000 | {bf['single_thread_p50_ms']:.3f} | "
        f"{bf['single_thread_p95_ms']:.3f} | {bf['single_thread_qps']:.1f} | {bf['multi_thread_qps']:.1f} | "
        f"{raw_mib:.2f} | - | 0 |"
    )

    for row in tdb["unfiltered"]:
        lines.append(
            f"| TrajectDB `.tivf` Unfiltered (nprobe={row['nprobe']}) | {row['recall_at_k']:.4f} | "
            f"{row['single_thread_p50_ms']:.3f} | {row['single_thread_p95_ms']:.3f} | "
            f"{row['single_thread_qps']:.1f} | {row['multi_thread_qps']:.1f} | "
            f"{idx_ram_mib:.3f} ({work_ram_mib:.1f} cached) | {disk_mib:.2f} | {row['cross_tenant_leaks']} |"
        )

    for row in tdb["acorn_tenant_filtered"]:
        lines.append(
            f"| TrajectDB `.tivf` ACORN Tenant-Filtered (nprobe={row['nprobe']}) | {row['recall_at_k']:.4f} | "
            f"{row['single_thread_p50_ms']:.3f} | {row['single_thread_p95_ms']:.3f} | "
            f"{row['single_thread_qps']:.1f} | {row['multi_thread_qps']:.1f} | "
            f"{idx_ram_mib:.3f} ({work_ram_mib:.1f} cached) | {disk_mib:.2f} | {row['cross_tenant_leaks']} |"
        )

    for b in baselines:
        b_ram = (b["ram_bytes"] / mib) if b.get("ram_bytes") is not None else None
        b_disk = (b["disk_bytes"] / mib) if b.get("disk_bytes") is not None else None
        lines.append(
            f"| {b['engine']} | {b['recall_at_k']:.4f} | "
            f"{fmt_opt(b.get('single_thread_p50_ms'), '.3f')} | "
            f"{fmt_opt(b.get('single_thread_p95_ms'), '.3f')} | "
            f"{fmt_opt(b.get('single_thread_qps'), '.1f')} | "
            f"{fmt_opt(b.get('multi_thread_qps'), '.1f')} | "
            f"{fmt_opt(b_ram, '.2f')} | {fmt_opt(b_disk, '.2f')} | {b.get('cross_tenant_leaks', 0)} |"
        )

    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Reproducible Multi-Tenant ANN Benchmark Runner (TrajectDB .tivf vs Baselines)"
    )
    parser.add_argument("--vectors", type=int, default=100_000, help="Number of corpus vectors (default: 100000)")
    parser.add_argument("--dim", type=int, default=384, help="Embedding dimensionality (default: 384)")
    parser.add_argument("--nlist", type=int, default=0, help="IVF cluster count (0 = auto sqrt(N))")
    parser.add_argument("--tenants", type=int, default=100, help="Distinct tenants (default: 100)")
    parser.add_argument("--queries", type=int, default=200, help="Query count (default: 200)")
    parser.add_argument("--top-k", type=int, default=10, help="Top-K neighbors (default: 10)")
    parser.add_argument("--nprobes", type=str, default="8,16,32,64", help="Comma-separated nprobe curve")
    parser.add_argument("--threads", type=int, default=0, help="Worker thread count (0 = auto)")
    parser.add_argument("--cache-mb", type=int, default=128, help="TrajectDB block cache budget in MiB")
    parser.add_argument("--sq8-only", action="store_true", help="Disable TV01 exact rerank (SQ8 rerank mode)")
    parser.add_argument("--seed", type=int, default=None, help="Deterministic dataset RNG seed")
    parser.add_argument("--bench-bin", type=str, default=None, help="Path to prebuilt bench_ann_1m binary")
    parser.add_argument(
        "--baselines",
        type=str,
        default="auto",
        help="Optional in-process baselines: 'auto', 'none', or CSV of numpy,hnswlib,faiss",
    )
    parser.add_argument("--qdrant-url", type=str, default=None, help="Optional live Qdrant HTTP URL")
    parser.add_argument("--pg-dsn", type=str, default=None, help="Optional PostgreSQL+pgvector DSN")
    parser.add_argument("--out-json", type=str, default=None, help="Write combined JSON results to path")
    args = parser.parse_args()

    bench_bin = ensure_bench_binary(args.bench_bin)

    requested_baselines: list[str] = []
    if args.baselines.lower() == "auto":
        for name in ("numpy", "hnswlib", "faiss"):
            if module_available(name):
                requested_baselines.append(name)
    elif args.baselines.lower() != "none":
        for name in args.baselines.split(","):
            name = name.strip().lower()
            if name and module_available(name):
                requested_baselines.append(name)
            elif name:
                print(f"[ann-bench] skipping unavailable baseline '{name}'", file=sys.stderr)

    need_export = bool(requested_baselines or args.qdrant_url or args.pg_dsn)

    with tempfile.TemporaryDirectory(prefix="trajectdb_ann_bench_") as tmp_str:
        tmp_dir = Path(tmp_str)
        tdb_json_path = tmp_dir / "tdb_report.json"
        export_dir = tmp_dir / "dataset"

        cmd = [
            str(bench_bin),
            "--vectors",
            str(args.vectors),
            "--dim",
            str(args.dim),
            "--nlist",
            str(args.nlist),
            "--tenants",
            str(args.tenants),
            "--queries",
            str(args.queries),
            "--top-k",
            str(args.top_k),
            "--nprobes",
            args.nprobes,
            "--cache-mb",
            str(args.cache_mb),
            "--out-json",
            str(tdb_json_path),
        ]
        if args.threads > 0:
            cmd.extend(["--threads", str(args.threads)])
        if args.sq8_only:
            cmd.append("--sq8-only")
        if args.seed is not None:
            cmd.extend(["--seed", str(args.seed)])
        if need_export:
            cmd.extend(["--export-dir", str(export_dir)])

        print(f"[ann-bench] running: {' '.join(cmd)}", file=sys.stderr)
        subprocess.run(cmd, cwd=str(REPO_ROOT), check=True)
        tdb_report = json.loads(tdb_json_path.read_text())

        baselines_out: list[dict[str, Any]] = []
        if need_export:
            ds = load_exported_dataset(export_dir)
            eff_threads = int(tdb_report["config"]["threads"])
            if "numpy" in requested_baselines:
                print("[ann-bench] running NumPy flat baseline...", file=sys.stderr)
                baselines_out.append(run_numpy_baseline(ds))
            if "hnswlib" in requested_baselines:
                print("[ann-bench] running hnswlib HNSW baseline...", file=sys.stderr)
                baselines_out.extend(run_hnswlib_baseline(ds, eff_threads))
            if "faiss" in requested_baselines:
                print("[ann-bench] running FAISS HNSW baseline...", file=sys.stderr)
                baselines_out.extend(run_faiss_baseline(ds, eff_threads))
            if args.qdrant_url:
                print(f"[ann-bench] running Qdrant baseline against {args.qdrant_url}...", file=sys.stderr)
                baselines_out.extend(run_qdrant_baseline(ds, args.qdrant_url))
            if args.pg_dsn:
                print("[ann-bench] running pgvector baseline...", file=sys.stderr)
                baselines_out.extend(run_pgvector_baseline(ds, args.pg_dsn))

    md = render_markdown_report(tdb_report, baselines_out)
    print()
    print(md)

    combined = {
        "trajectdb_tivf": tdb_report,
        "baselines": baselines_out,
    }
    if args.out_json:
        out_path = Path(args.out_json)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(combined, indent=2) + "\n")
        print(f"\n[ann-bench] wrote combined JSON report to {out_path}", file=sys.stderr)

    # Hard safety invariant: zero ACORN cross-tenant leaks across all nprobes!
    for row in tdb_report.get("acorn_tenant_filtered", []):
        if int(row.get("cross_tenant_leaks", 0)) != 0:
            print(
                f"ERROR: ACORN cross_tenant_leaks={row['cross_tenant_leaks']} for nprobe={row['nprobe']}",
                file=sys.stderr,
            )
            return 2

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
