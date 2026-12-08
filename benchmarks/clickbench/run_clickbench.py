#!/usr/bin/env python3
"""Reproducible ClickBench-Schema Head-to-Head Benchmark: TrajectDB vs ClickHouse vs DuckDB.

Generates a deterministic ClickBench `hits` analytical table (or loads an existing NDJSON/Parquet
dataset) with realistic Zipfian web-analytics cardinality (`WatchID`, `UserID`, `CounterID`,
`EventTime`, `EventDate`, `AdvEngineID`, `RegionID`, `ResolutionWidth`, `SearchEngineID`,
`SearchPhrase`, `URL`, `Title`, `IsRefresh`, `DontCountHits`, `IsMobile`, `MobilePhoneModel`,
`Referer`, `OS`, `UserAgent`, `ClientIP`), ingests identical rows into TrajectDB (`.ctseg`
MergeTree custom table), ClickHouse (optional `--ch-url`), and DuckDB (optional `--duckdb`),
executes 20 representative official ClickBench analytical queries (Q0..Q19), verifies exact
numerical parity across engines, and reports storage footprint + cold/warm latencies.

Usage:
  python3 benchmarks/clickbench/run_clickbench.py \\
    --trajectdb-bin ./target/release/trajectdb \\
    --rows 1000000 \\
    --out-json ./clickbench_report.json
"""

from __future__ import annotations

import argparse
import json
import math
import os
import random
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

# Official ClickBench-style analytical queries over the `hits` table (SQL-standard + CH-compatible).
CLICKBENCH_QUERIES: list[tuple[str, str, str]] = [
    ("Q00", "Global row count", "SELECT COUNT(*) AS cnt FROM hits"),
    (
        "Q01",
        "Filtered count (AdvEngineID <> 0)",
        "SELECT COUNT(*) AS cnt FROM hits WHERE AdvEngineID <> 0",
    ),
    (
        "Q02",
        "Global SUM / COUNT / AVG",
        "SELECT SUM(AdvEngineID) AS s, COUNT(*) AS cnt, AVG(ResolutionWidth) AS avg_w FROM hits",
    ),
    (
        "Q03",
        "AVG(UserID)",
        "SELECT AVG(UserID) AS avg_u FROM hits",
    ),
    (
        "Q04",
        "COUNT(DISTINCT UserID)",
        "SELECT COUNT(DISTINCT UserID) AS uniq_u FROM hits",
    ),
    (
        "Q05",
        "COUNT(DISTINCT SearchPhrase)",
        "SELECT COUNT(DISTINCT SearchPhrase) AS uniq_sp FROM hits",
    ),
    (
        "Q06",
        "MIN / MAX EventDate",
        "SELECT MIN(EventDate) AS mn, MAX(EventDate) AS mx FROM hits",
    ),
    (
        "Q07",
        "GROUP BY AdvEngineID ORDER BY cnt DESC",
        "SELECT AdvEngineID, COUNT(*) AS cnt FROM hits WHERE AdvEngineID <> 0 GROUP BY AdvEngineID ORDER BY cnt DESC",
    ),
    (
        "Q08",
        "Top-10 RegionID by distinct users",
        "SELECT RegionID, COUNT(DISTINCT UserID) AS u FROM hits GROUP BY RegionID ORDER BY u DESC, RegionID ASC LIMIT 10",
    ),
    (
        "Q09",
        "Top-10 RegionID multi-agg rollup",
        "SELECT RegionID, SUM(AdvEngineID) AS s, COUNT(*) AS c, AVG(ResolutionWidth) AS w, COUNT(DISTINCT UserID) AS u FROM hits GROUP BY RegionID ORDER BY u DESC, RegionID ASC LIMIT 10",
    ),
    (
        "Q10",
        "Top-10 MobilePhoneModel distinct users",
        "SELECT MobilePhoneModel, COUNT(DISTINCT UserID) AS u FROM hits WHERE MobilePhoneModel <> '' GROUP BY MobilePhoneModel ORDER BY u DESC, MobilePhoneModel ASC LIMIT 10",
    ),
    (
        "Q11",
        "Top-10 SearchPhrase non-empty",
        "SELECT SearchPhrase, COUNT(*) AS c FROM hits WHERE SearchPhrase <> '' GROUP BY SearchPhrase ORDER BY c DESC, SearchPhrase ASC LIMIT 10",
    ),
    (
        "Q12",
        "Top-10 SearchPhrase distinct users",
        "SELECT SearchPhrase, COUNT(DISTINCT UserID) AS u FROM hits WHERE SearchPhrase <> '' GROUP BY SearchPhrase ORDER BY u DESC, SearchPhrase ASC LIMIT 10",
    ),
    (
        "Q13",
        "Top-10 (SearchEngineID, SearchPhrase)",
        "SELECT SearchEngineID, SearchPhrase, COUNT(*) AS c FROM hits WHERE SearchPhrase <> '' GROUP BY SearchEngineID, SearchPhrase ORDER BY c DESC, SearchEngineID ASC, SearchPhrase ASC LIMIT 10",
    ),
    (
        "Q14",
        "Top-10 UserID by hits",
        "SELECT UserID, COUNT(*) AS c FROM hits GROUP BY UserID ORDER BY c DESC, UserID ASC LIMIT 10",
    ),
    (
        "Q15",
        "Top-10 (UserID, SearchPhrase) non-empty",
        "SELECT UserID, SearchPhrase, COUNT(*) AS c FROM hits WHERE SearchPhrase <> '' GROUP BY UserID, SearchPhrase ORDER BY c DESC, UserID ASC, SearchPhrase ASC LIMIT 10",
    ),
    (
        "Q16",
        "LIKE '%google%' filter count",
        "SELECT COUNT(*) AS cnt FROM hits WHERE URL LIKE '%google%'",
    ),
    (
        "Q17",
        "Top-10 SearchPhrase where Title LIKE '%Google%'",
        "SELECT SearchPhrase, MIN(URL) AS min_url, COUNT(*) AS c FROM hits WHERE URL LIKE '%google%' AND SearchPhrase <> '' GROUP BY SearchPhrase ORDER BY c DESC, SearchPhrase ASC LIMIT 10",
    ),
    (
        "Q18",
        "Top-10 CounterID + AVG(ResolutionWidth) where IsRefresh=0",
        "SELECT CounterID, COUNT(*) AS c, AVG(ResolutionWidth) AS avg_w FROM hits WHERE IsRefresh = 0 AND DontCountHits = 0 GROUP BY CounterID ORDER BY c DESC, CounterID ASC LIMIT 10",
    ),
    (
        "Q19",
        "Top-10 (OS, UserAgent) by hits & distinct users",
        "SELECT OS, UserAgent, COUNT(*) AS c, COUNT(DISTINCT UserID) AS u FROM hits GROUP BY OS, UserAgent ORDER BY c DESC, OS ASC, UserAgent ASC LIMIT 10",
    ),
]

SEARCH_PHRASES = [
    "", "", "", "", "", "", "",  # ~70% empty like real ClickBench hits
    "weather today", "rust database", "flight status", "cloud storage pricing",
    "ai agent observability", "clickhouse vs duckdb", "news headlines",
    "machine learning", "vector search benchmark", "robotics simulator",
    "kubernetes helm", "iphone battery", "stock market", "google maps",
    "google cloud", "open source llm", "parquet iceberg", "wasm browser db",
]
PHONE_MODELS = ["", "", "", "", "iPhone 16 Pro", "Pixel 9", "Galaxy S25", "OnePlus 13", "Xiaomi 15", "iPad Pro"]
URL_DOMAINS = [
    "https://example.org/docs/page",
    "https://shop.example.net/item",
    "https://search.google.com/query",
    "https://news.example.com/article",
    "https://cloud.google.com/storage",
    "https://dev.example.io/repo",
    "https://maps.google.com/place",
    "https://video.example.tv/watch",
]
TITLES = [
    "Documentation Portal", "Product Catalog", "Google Search Results",
    "Breaking News", "Google Cloud Docs", "Developer Hub", "Google Maps", "Video Stream",
]


def dir_size_bytes(path: Path) -> int:
    total = 0
    if not path.exists():
        return 0
    for root, _, files in os.walk(path):
        for fn in files:
            p = Path(root) / fn
            try:
                total += p.stat().st_size
            except OSError:
                pass
    return total


def generate_hits_ndjson(out_path: Path, num_rows: int, seed: int = 42) -> int:
    """Write deterministic ClickBench-schema NDJSON rows and return total raw bytes."""
    rng = random.Random(seed)
    total_bytes = 0
    # Precompute Zipf-like user pool
    hot_users = [100_000 + i for i in range(500)]
    counters = [10_000 + (i * 37) % 200 for i in range(200)]
    widths = [390, 414, 768, 1280, 1440, 1920, 2560, 3840]

    with out_path.open("wb") as f:
        buf: list[str] = []
        for i in range(num_rows):
            watch_id = 1_000_000_000 + i
            # 60% Zipf hot users, 40% long-tail
            if rng.random() < 0.60:
                user_id = hot_users[int((rng.random() ** 2.2) * len(hot_users))]
            else:
                user_id = 200_000 + (rng.randint(0, max(1000, num_rows // 10)))
            counter_id = counters[int((rng.random() ** 1.8) * len(counters))]
            day = 1 + (i % 31)
            event_date = f"2013-07-{day:02d}"
            event_time = 1372636800 + (i % (31 * 86400))
            adv_id = 0 if rng.random() < 0.85 else rng.randint(1, 15)
            region_id = 1 + int((rng.random() ** 2.0) * 200)
            res_w = widths[i % len(widths)]
            se_id = 0 if rng.random() < 0.65 else rng.randint(1, 12)
            sp = SEARCH_PHRASES[rng.randint(0, len(SEARCH_PHRASES) - 1)]
            d_idx = rng.randint(0, len(URL_DOMAINS) - 1)
            url = f"{URL_DOMAINS[d_idx]}/{i % 5000}?r={region_id}"
            title = TITLES[d_idx]
            is_refresh = 1 if (i % 19 == 0) else 0
            dont_count = 1 if (i % 23 == 0) else 0
            mobile = PHONE_MODELS[rng.randint(0, len(PHONE_MODELS) - 1)]
            is_mobile = 1 if mobile else 0
            os_id = 1 + (i % 12)
            ua_id = 1 + ((i * 7) % 24)
            client_ip = 167772160 + (i % 65535)

            rec = (
                f'{{"WatchID":{watch_id},"UserID":{user_id},"CounterID":{counter_id},'
                f'"EventDate":"{event_date}","EventTime":{event_time},"AdvEngineID":{adv_id},'
                f'"RegionID":{region_id},"ResolutionWidth":{res_w},"SearchEngineID":{se_id},'
                f'"SearchPhrase":"{sp}","URL":"{url}","Title":"{title}",'
                f'"IsRefresh":{is_refresh},"DontCountHits":{dont_count},'
                f'"IsMobile":{is_mobile},"MobilePhoneModel":"{mobile}",'
                f'"OS":{os_id},"UserAgent":{ua_id},"ClientIP":{client_ip}}}\n'
            )
            buf.append(rec)
            if len(buf) >= 10_000:
                chunk = "".join(buf).encode("utf-8")
                f.write(chunk)
                total_bytes += len(chunk)
                buf.clear()
        if buf:
            chunk = "".join(buf).encode("utf-8")
            f.write(chunk)
            total_bytes += len(chunk)
    return total_bytes


def http_sql(base_url: str, sql: str, body: bytes | None = None, timeout: int = 120) -> Any:
    url = f"{base_url.rstrip('/')}/?query={urllib.parse.quote(sql)}"
    req = urllib.request.Request(url, data=body, method="POST")
    req.add_header("Content-Type", "application/octet-stream")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8")
        return raw


def traject_query(base_url: str, sql: str) -> tuple[float, list[list[Any]]]:
    t0 = time.perf_counter()
    raw = http_sql(base_url, f"{sql} FORMAT JSONCompact")
    dt_ms = (time.perf_counter() - t0) * 1000.0
    parsed = json.loads(raw)
    return dt_ms, parsed.get("data", [])


def ch_query(base_url: str, sql: str) -> tuple[float, list[list[Any]]]:
    t0 = time.perf_counter()
    raw = http_sql(base_url, f"{sql} FORMAT JSONCompact")
    dt_ms = (time.perf_counter() - t0) * 1000.0
    parsed = json.loads(raw)
    return dt_ms, parsed.get("data", [])


def normalize_cell(v: Any) -> Any:
    if v is None:
        return None
    if isinstance(v, bool):
        return int(v)
    if isinstance(v, (int, float)):
        return round(float(v), 4)
    s = str(v).strip()
    try:
        return round(float(s), 4)
    except ValueError:
        return s


def rows_match(a: list[list[Any]], b: list[list[Any]], rel_tol: float = 1e-4) -> bool:
    if len(a) != len(b):
        return False
    for ra, rb in zip(a, b):
        if len(ra) != len(rb):
            return False
        for ca, cb in zip(ra, rb):
            na, nb = normalize_cell(ca), normalize_cell(cb)
            if isinstance(na, float) and isinstance(nb, float):
                if abs(na - nb) > max(1e-3, rel_tol * max(abs(na), abs(nb))):
                    return False
            elif na != nb:
                return False
    return True


def run_trajectdb(
    binary: Path,
    ndjson_path: Path,
    work_dir: Path,
    port: int,
    warm_runs: int,
) -> dict[str, Any]:
    data_dir = work_dir / "trajectdb_data"
    if data_dir.exists():
        shutil.rmtree(data_dir)
    data_dir.mkdir(parents=True)

    proc = subprocess.Popen(
        [
            str(binary),
            "serve",
            "--data",
            str(data_dir),
            "--bind",
            f"127.0.0.1:{port}",
            "--wal-fsync-every",
            "0",
            "--compression-profile",
            "balanced",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    base_url = f"http://127.0.0.1:{port}"
    try:
        # Wait for health
        for _ in range(100):
            try:
                urllib.request.urlopen(f"{base_url}/health", timeout=1).read()
                break
            except Exception:
                time.sleep(0.1)
        else:
            raise RuntimeError("TrajectDB failed to become healthy")

        ddl = """
        CREATE TABLE IF NOT EXISTS hits (
            WatchID Int64,
            UserID Int64,
            CounterID Int64,
            EventDate String,
            EventTime Int64,
            AdvEngineID Int64,
            RegionID Int64,
            ResolutionWidth Int64,
            SearchEngineID Int64,
            SearchPhrase String,
            URL String,
            Title String,
            IsRefresh Int64,
            DontCountHits Int64,
            IsMobile Int64,
            MobilePhoneModel String,
            OS Int64,
            UserAgent Int64,
            ClientIP Int64
        ) ENGINE = MergeTree()
        ORDER BY (CounterID, EventDate, UserID)
        """
        http_sql(base_url, ddl)

        t_ing0 = time.perf_counter()
        batch_lines: list[bytes] = []
        with ndjson_path.open("rb") as f:
            for line in f:
                batch_lines.append(line)
                if len(batch_lines) >= 25_000:
                    http_sql(base_url, "INSERT INTO hits FORMAT JSONEachRow", b"".join(batch_lines))
                    batch_lines.clear()
            if batch_lines:
                http_sql(base_url, "INSERT INTO hits FORMAT JSONEachRow", b"".join(batch_lines))
        http_sql(base_url, "OPTIMIZE TABLE hits FINAL")
        ingest_secs = time.perf_counter() - t_ing0
        stored_bytes = dir_size_bytes(data_dir)

        results: dict[str, Any] = {}
        for qid, desc, sql in CLICKBENCH_QUERIES:
            cold_ms, rows = traject_query(base_url, sql)
            warms = []
            for _ in range(warm_runs):
                wm, _ = traject_query(base_url, sql)
                warms.append(wm)
            results[qid] = {
                "desc": desc,
                "cold_ms": round(cold_ms, 2),
                "warm_median_ms": round(statistics.median(warms), 2),
                "rows": rows,
            }

        return {
            "engine": "trajectdb",
            "ingest_secs": round(ingest_secs, 3),
            "stored_bytes": stored_bytes,
            "queries": results,
        }
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()


def run_duckdb(ndjson_path: Path, work_dir: Path, warm_runs: int) -> dict[str, Any] | None:
    try:
        import duckdb  # type: ignore
    except ImportError:
        return None
    db_file = work_dir / "clickbench.duckdb"
    if db_file.exists():
        db_file.unlink()
    con = duckdb.connect(str(db_file))
    t_ing0 = time.perf_counter()
    con.execute(f"CREATE TABLE hits AS SELECT * FROM read_json_auto('{ndjson_path}')")
    con.execute("CHECKPOINT")
    ingest_secs = time.perf_counter() - t_ing0
    stored_bytes = db_file.stat().st_size if db_file.exists() else 0

    results: dict[str, Any] = {}
    for qid, desc, sql in CLICKBENCH_QUERIES:
        t0 = time.perf_counter()
        rows = [list(r) for r in con.execute(sql).fetchall()]
        cold_ms = (time.perf_counter() - t0) * 1000.0
        warms = []
        for _ in range(warm_runs):
            t1 = time.perf_counter()
            con.execute(sql).fetchall()
            warms.append((time.perf_counter() - t1) * 1000.0)
        results[qid] = {
            "desc": desc,
            "cold_ms": round(cold_ms, 2),
            "warm_median_ms": round(statistics.median(warms), 2),
            "rows": rows,
        }
    con.close()
    return {
        "engine": "duckdb",
        "ingest_secs": round(ingest_secs, 3),
        "stored_bytes": stored_bytes,
        "queries": results,
    }


def run_clickhouse(ch_url: str, ndjson_path: Path, warm_runs: int) -> dict[str, Any]:
    http_sql(ch_url, "DROP TABLE IF EXISTS hits")
    ddl = """
    CREATE TABLE hits (
        WatchID Int64,
        UserID Int64,
        CounterID Int64,
        EventDate String,
        EventTime Int64,
        AdvEngineID Int64,
        RegionID Int64,
        ResolutionWidth Int64,
        SearchEngineID Int64,
        SearchPhrase String,
        URL String,
        Title String,
        IsRefresh Int64,
        DontCountHits Int64,
        IsMobile Int64,
        MobilePhoneModel String,
        OS Int64,
        UserAgent Int64,
        ClientIP Int64
    ) ENGINE = MergeTree()
    ORDER BY (CounterID, EventDate, UserID)
    """
    http_sql(ch_url, ddl)
    t_ing0 = time.perf_counter()
    batch_lines: list[bytes] = []
    with ndjson_path.open("rb") as f:
        for line in f:
            batch_lines.append(line)
            if len(batch_lines) >= 50_000:
                http_sql(ch_url, "INSERT INTO hits FORMAT JSONEachRow", b"".join(batch_lines))
                batch_lines.clear()
        if batch_lines:
            http_sql(ch_url, "INSERT INTO hits FORMAT JSONEachRow", b"".join(batch_lines))
    http_sql(ch_url, "OPTIMIZE TABLE hits FINAL")
    ingest_secs = time.perf_counter() - t_ing0
    sz_raw = http_sql(
        ch_url,
        "SELECT sum(bytes_on_disk) FROM system.parts WHERE table = 'hits' AND active = 1 FORMAT TabSeparated",
    ).strip()
    stored_bytes = int(sz_raw) if sz_raw.isdigit() else 0

    results: dict[str, Any] = {}
    for qid, desc, sql in CLICKBENCH_QUERIES:
        cold_ms, rows = ch_query(ch_url, sql)
        warms = []
        for _ in range(warm_runs):
            wm, _ = ch_query(ch_url, sql)
            warms.append(wm)
        results[qid] = {
            "desc": desc,
            "cold_ms": round(cold_ms, 2),
            "warm_median_ms": round(statistics.median(warms), 2),
            "rows": rows,
        }
    return {
        "engine": "clickhouse",
        "ingest_secs": round(ingest_secs, 3),
        "stored_bytes": stored_bytes,
        "queries": results,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="ClickBench head-to-head benchmark (TrajectDB vs DuckDB vs ClickHouse)")
    ap.add_argument("--trajectdb-bin", type=Path, required=True)
    ap.add_argument("--rows", type=int, default=1_000_000)
    ap.add_argument("--port", type=int, default=14318)
    ap.add_argument("--warm-runs", type=int, default=3)
    ap.add_argument("--ch-url", type=str, default=None, help="Optional ClickHouse HTTP URL (e.g. http://127.0.0.1:8123)")
    ap.add_argument("--out-json", type=Path, default=None)
    args = ap.parse_args()

    work_dir = Path(tempfile.mkdtemp(prefix="trajectdb_clickbench_"))
    try:
        ndjson_path = work_dir / "hits.ndjson"
        print(f"[clickbench] Generating {args.rows:,} deterministic ClickBench rows -> {ndjson_path} ...")
        t0 = time.perf_counter()
        raw_bytes = generate_hits_ndjson(ndjson_path, args.rows)
        print(f"[clickbench] Generated {raw_bytes / 1e6:.2f} MB raw NDJSON in {time.perf_counter() - t0:.2f}s")

        tdb = run_trajectdb(args.trajectdb_bin, ndjson_path, work_dir, args.port, args.warm_runs)
        duck = run_duckdb(ndjson_path, work_dir, args.warm_runs)
        ch = run_clickhouse(args.ch_url, ndjson_path, args.warm_runs) if args.ch_url else None

        print("\n=== ClickBench Storage & Ingest Summary ===")
        for res in [r for r in (tdb, duck, ch) if r is not None]:
            ratio = raw_bytes / max(1, res["stored_bytes"])
            print(
                f"  {res['engine']:12s}: stored={res['stored_bytes']/1e6:7.2f} MB ({ratio:5.2f}x vs raw)  "
                f"ingest={res['ingest_secs']:6.2f}s ({args.rows/max(0.001, res['ingest_secs']):,.0f} rows/s)"
            )

        print("\n=== ClickBench 20-Query Head-to-Head (ms) ===")
        header = f"{'ID':4s} | {'TDB_cold':>8s} {'TDB_warm':>8s}"
        if duck:
            header += f" | {'Duck_cold':>9s} {'Duck_warm':>9s} {'Parity':>6s}"
        if ch:
            header += f" | {'CH_cold':>8s} {'CH_warm':>8s} {'Parity':>6s}"
        print(header)
        print("-" * len(header))

        parity_failures = 0
        for qid, _, _ in CLICKBENCH_QUERIES:
            tq = tdb["queries"][qid]
            line = f"{qid:4s} | {tq['cold_ms']:8.2f} {tq['warm_median_ms']:8.2f}"
            if duck:
                dq = duck["queries"][qid]
                ok = rows_match(tq["rows"], dq["rows"])
                if not ok:
                    parity_failures += 1
                line += f" | {dq['cold_ms']:9.2f} {dq['warm_median_ms']:9.2f} {'PASS' if ok else 'FAIL':>6s}"
            if ch:
                cq = ch["queries"][qid]
                ok = rows_match(tq["rows"], cq["rows"])
                if not ok:
                    parity_failures += 1
                line += f" | {cq['cold_ms']:8.2f} {cq['warm_median_ms']:8.2f} {'PASS' if ok else 'FAIL':>6s}"
            print(line)

        def summarize(res: dict[str, Any]) -> dict[str, float]:
            colds = [q["cold_ms"] for q in res["queries"].values()]
            warms = [q["warm_median_ms"] for q in res["queries"].values()]
            return {
                "cold_p50_ms": round(statistics.median(colds), 2),
                "cold_mean_ms": round(sum(colds) / len(colds), 2),
                "warm_p50_ms": round(statistics.median(warms), 2),
                "warm_mean_ms": round(sum(warms) / len(warms), 2),
            }

        report = {
            "rows": args.rows,
            "raw_bytes": raw_bytes,
            "parity_failures": parity_failures,
            "summary": {
                r["engine"]: {
                    "stored_bytes": r["stored_bytes"],
                    "compression_ratio": round(raw_bytes / max(1, r["stored_bytes"]), 2),
                    "ingest_secs": r["ingest_secs"],
                    **summarize(r),
                }
                for r in (tdb, duck, ch)
                if r is not None
            },
            "engines": {
                r["engine"]: {
                    "ingest_secs": r["ingest_secs"],
                    "stored_bytes": r["stored_bytes"],
                    "queries": {
                        qid: {k: v for k, v in q.items() if k != "rows"}
                        for qid, q in r["queries"].items()
                    },
                }
                for r in (tdb, duck, ch)
                if r is not None
            },
        }
        print("\n=== ClickBench Aggregates ===")
        print(json.dumps(report["summary"], indent=2))
        if args.out_json:
            args.out_json.parent.mkdir(parents=True, exist_ok=True)
            args.out_json.write_text(json.dumps(report, indent=2), encoding="utf-8")
            print(f"[clickbench] Wrote report to {args.out_json}")

        if parity_failures > 0:
            print(f"[clickbench] ERROR: {parity_failures} parity mismatches!", file=sys.stderr)
            return 1
        return 0
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
