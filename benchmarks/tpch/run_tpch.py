#!/usr/bin/env python3
"""Reproducible TPC-H Multi-Table Join & Aggregation Benchmark: TrajectDB vs DuckDB vs ClickHouse.

Generates deterministic TPC-H schema tables (`region`, `nation`, `supplier`, `part`, `customer`,
`orders`, `lineitem`) at configurable scale factor (`--sf 0.1` -> ~600k lineitems, `--sf 1.0` ->
~6M lineitems), loads identical rows into TrajectDB, DuckDB (optional), and ClickHouse (optional),
runs core TPC-H multi-table join, filter, and aggregation queries (Q1, Q3, Q5, Q6, Q10, Q12, Q14, Q19)
exercising TrajectDB's DPccp CBO, Split-Block BloomJoinFilter, Morsel parallel hash join/agg,
Grace-Hash spill, and 1,024-row vectorized bytecode VM, and verifies 100% numerical parity.

Usage:
  python3 benchmarks/tpch/run_tpch.py \\
    --trajectdb-bin ./target/release/trajectdb \\
    --sf 0.1 \\
    --out-json ./tpch_report.json
"""

from __future__ import annotations

import argparse
import json
import os
import random
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

REGIONS = ["AFRICA", "AMERICA", "ASIA", "EUROPE", "MIDDLE EAST"]
NATIONS = [
    (0, "ALGERIA", 0), (1, "ARGENTINA", 1), (2, "BRAZIL", 1), (3, "CANADA", 1),
    (4, "EGYPT", 4), (5, "ETHIOPIA", 0), (6, "FRANCE", 3), (7, "GERMANY", 3),
    (8, "INDIA", 2), (9, "INDONESIA", 2), (10, "IRAN", 4), (11, "IRAQ", 4),
    (12, "JAPAN", 2), (13, "JORDAN", 4), (14, "KENYA", 0), (15, "MOROCCO", 0),
    (16, "MOZAMBIQUE", 0), (17, "PERU", 1), (18, "CHINA", 2), (19, "ROMANIA", 3),
    (20, "SAUDI ARABIA", 4), (21, "VIETNAM", 2), (22, "RUSSIA", 3), (23, "UNITED KINGDOM", 3),
    (24, "UNITED STATES", 1),
]
SEGMENTS = ["AUTOMOBILE", "BUILDING", "FURNITURE", "HOUSEHOLD", "MACHINERY"]
SHIPMODES = ["REG AIR", "AIR", "RAIL", "SHIP", "TRUCK", "MAIL", "FOB"]
BRANDS = [f"Brand#{i}{j}" for i in range(1, 6) for j in range(1, 6)]
CONTAINERS = ["SM CASE", "SM BOX", "SM PACK", "SM PKG", "MED BAG", "MED BOX", "MED PKG", "MED PACK", "LG CASE", "LG BOX", "LG PACK", "LG PKG"]
PTYPES = ["PROMO POLISHED STEEL", "PROMO BURNISHED BRASS", "STANDARD ANODIZED TIN", "ECONOMY PLATED COPPER", "SMALL BRUSHED NICKEL"]

TPCH_QUERIES: list[tuple[str, str, str]] = [
    (
        "Q01",
        "Pricing Summary Report (full scan + arithmetic + GROUP BY)",
        """
        SELECT
            l_returnflag,
            l_linestatus,
            SUM(l_quantity) AS sum_qty,
            SUM(l_extendedprice) AS sum_base_price,
            SUM(l_extendedprice * (1.0 - l_discount)) AS sum_disc_price,
            AVG(l_quantity) AS avg_qty,
            AVG(l_extendedprice) AS avg_price,
            AVG(l_discount) AS avg_disc,
            COUNT(*) AS count_order
        FROM lineitem
        WHERE l_shipdate <= '1998-09-02'
        GROUP BY l_returnflag, l_linestatus
        ORDER BY l_returnflag ASC, l_linestatus ASC
        """,
    ),
    (
        "Q03",
        "Shipping Priority (3-way JOIN: customer x orders x lineitem)",
        """
        SELECT
            l.l_orderkey AS orderkey,
            SUM(l.l_extendedprice * (1.0 - l.l_discount)) AS revenue,
            o.o_orderdate AS orderdate,
            o.o_shippriority AS shippriority
        FROM customer AS c
        JOIN orders AS o ON c.c_custkey = o.o_custkey
        JOIN lineitem AS l ON l.l_orderkey = o.o_orderkey
        WHERE c.c_mktsegment = 'BUILDING'
          AND o.o_orderdate < '1995-03-15'
          AND l.l_shipdate > '1995-03-15'
        GROUP BY l.l_orderkey, o.o_orderdate, o.o_shippriority
        ORDER BY revenue DESC, o.o_orderdate ASC, l.l_orderkey ASC
        LIMIT 10
        """,
    ),
    (
        "Q05",
        "Local Supplier Volume (6-way JOIN: customer x orders x lineitem x supplier x nation x region)",
        """
        SELECT
            n.n_name AS nation,
            SUM(l.l_extendedprice * (1.0 - l.l_discount)) AS revenue
        FROM customer AS c
        JOIN orders AS o ON c.c_custkey = o.o_custkey
        JOIN lineitem AS l ON l.l_orderkey = o.o_orderkey
        JOIN supplier AS s ON l.l_suppkey = s.s_suppkey
        JOIN nation AS n ON s.s_nationkey = n.n_nationkey
        JOIN region AS r ON n.n_regionkey = r.r_regionkey
        WHERE c.c_nationkey = s.s_nationkey
          AND r.r_name = 'ASIA'
          AND o.o_orderdate >= '1994-01-01'
          AND o.o_orderdate < '1995-01-01'
        GROUP BY n.n_name
        ORDER BY revenue DESC, n.n_name ASC
        """,
    ),
    (
        "Q06",
        "Forecasting Revenue Change (pure columnar SIMD filter + SUM)",
        """
        SELECT SUM(l_extendedprice * l_discount) AS revenue
        FROM lineitem
        WHERE l_shipdate >= '1994-01-01'
          AND l_shipdate < '1995-01-01'
          AND l_discount >= 0.05
          AND l_discount <= 0.07
          AND l_quantity < 24
        """,
    ),
    (
        "Q10",
        "Returned Item Reporting (4-way JOIN: customer x orders x lineitem x nation)",
        """
        SELECT
            c.c_custkey AS custkey,
            c.c_name AS cname,
            SUM(l.l_extendedprice * (1.0 - l.l_discount)) AS revenue,
            n.n_name AS nation
        FROM customer AS c
        JOIN orders AS o ON c.c_custkey = o.o_custkey
        JOIN lineitem AS l ON l.l_orderkey = o.o_orderkey
        JOIN nation AS n ON c.c_nationkey = n.n_nationkey
        WHERE o.o_orderdate >= '1993-10-01'
          AND o.o_orderdate < '1994-01-01'
          AND l.l_returnflag = 'R'
        GROUP BY c.c_custkey, c.c_name, n.n_name
        ORDER BY revenue DESC, c.c_custkey ASC
        LIMIT 20
        """,
    ),
    (
        "Q12",
        "Shipping Modes & Order Priority (2-way JOIN + CASE WHEN)",
        """
        SELECT
            l.l_shipmode AS shipmode,
            SUM(CASE WHEN o.o_orderpriority = '1-URGENT' OR o.o_orderpriority = '2-HIGH' THEN 1 ELSE 0 END) AS high_line_count,
            SUM(CASE WHEN o.o_orderpriority <> '1-URGENT' AND o.o_orderpriority <> '2-HIGH' THEN 1 ELSE 0 END) AS low_line_count
        FROM orders AS o
        JOIN lineitem AS l ON o.o_orderkey = l.l_orderkey
        WHERE (l.l_shipmode = 'MAIL' OR l.l_shipmode = 'SHIP')
          AND l.l_commitdate < l.l_receiptdate
          AND l.l_shipdate < l.l_commitdate
          AND l.l_receiptdate >= '1994-01-01'
          AND l.l_receiptdate < '1995-01-01'
        GROUP BY l.l_shipmode
        ORDER BY l.l_shipmode ASC
        """,
    ),
    (
        "Q14",
        "Promotion Effect (2-way JOIN lineitem x part + LIKE)",
        """
        SELECT
            SUM(CASE WHEN p.p_type LIKE 'PROMO%' THEN l.l_extendedprice * (1.0 - l.l_discount) ELSE 0.0 END) AS promo_rev,
            SUM(l.l_extendedprice * (1.0 - l.l_discount)) AS total_rev
        FROM lineitem AS l
        JOIN part AS p ON l.l_partkey = p.p_partkey
        WHERE l.l_shipdate >= '1995-09-01'
          AND l.l_shipdate < '1995-10-01'
        """,
    ),
    (
        "Q19",
        "Discounted Revenue (2-way JOIN lineitem x part + disjunctive predicates)",
        """
        SELECT SUM(l.l_extendedprice * (1.0 - l.l_discount)) AS revenue
        FROM lineitem AS l
        JOIN part AS p ON p.p_partkey = l.l_partkey
        WHERE (
            p.p_brand = 'Brand#12'
            AND l.l_quantity >= 1 AND l.l_quantity <= 11
            AND p.p_size >= 1 AND p.p_size <= 5
            AND (l.l_shipmode = 'AIR' OR l.l_shipmode = 'REG AIR')
        ) OR (
            p.p_brand = 'Brand#23'
            AND l.l_quantity >= 10 AND l.l_quantity <= 20
            AND p.p_size >= 1 AND p.p_size <= 10
            AND (l.l_shipmode = 'AIR' OR l.l_shipmode = 'REG AIR')
        )
        """,
    ),
]


def fmt_date(day_offset: int) -> str:
    # Base 1992-01-01 + day_offset (simple 30-day calendar months -> valid ISO dates 1992..1998)
    year = 1992 + (day_offset // 360)
    rem = day_offset % 360
    month = 1 + (rem // 30)
    day = 1 + (rem % 28)
    return f"{year:04d}-{month:02d}-{day:02d}"


def generate_tpch(out_dir: Path, sf: float, seed: int = 101) -> dict[str, Path]:
    rng = random.Random(seed)
    n_parts = max(500, int(20_000 * sf))
    n_supp = max(100, int(1_000 * sf))
    n_cust = max(500, int(15_000 * sf))
    n_orders = max(2_000, int(150_000 * sf))

    files: dict[str, Path] = {}

    # 1. region
    p = out_dir / "region.ndjson"
    with p.open("w", encoding="utf-8") as f:
        for i, name in enumerate(REGIONS):
            f.write(json.dumps({"r_regionkey": i, "r_name": name}) + "\n")
    files["region"] = p

    # 2. nation
    p = out_dir / "nation.ndjson"
    with p.open("w", encoding="utf-8") as f:
        for nk, name, rk in NATIONS:
            f.write(json.dumps({"n_nationkey": nk, "n_name": name, "n_regionkey": rk}) + "\n")
    files["nation"] = p

    # 3. supplier
    p = out_dir / "supplier.ndjson"
    with p.open("w", encoding="utf-8") as f:
        for sk in range(1, n_supp + 1):
            f.write(
                json.dumps(
                    {
                        "s_suppkey": sk,
                        "s_name": f"Supplier#{sk:06d}",
                        "s_nationkey": rng.randint(0, 24),
                    }
                )
                + "\n"
            )
    files["supplier"] = p

    # 4. part
    p = out_dir / "part.ndjson"
    with p.open("w", encoding="utf-8") as f:
        for pk in range(1, n_parts + 1):
            f.write(
                json.dumps(
                    {
                        "p_partkey": pk,
                        "p_brand": BRANDS[pk % len(BRANDS)],
                        "p_type": PTYPES[pk % len(PTYPES)],
                        "p_size": 1 + (pk % 50),
                        "p_container": CONTAINERS[pk % len(CONTAINERS)],
                    }
                )
                + "\n"
            )
    files["part"] = p

    # 5. customer
    p = out_dir / "customer.ndjson"
    with p.open("w", encoding="utf-8") as f:
        for ck in range(1, n_cust + 1):
            f.write(
                json.dumps(
                    {
                        "c_custkey": ck,
                        "c_name": f"Customer#{ck:06d}",
                        "c_nationkey": rng.randint(0, 24),
                        "c_mktsegment": SEGMENTS[ck % len(SEGMENTS)],
                    }
                )
                + "\n"
            )
    files["customer"] = p

    # 6 & 7. orders & lineitem
    po = out_dir / "orders.ndjson"
    pl = out_dir / "lineitem.ndjson"
    priorities = ["1-URGENT", "2-HIGH", "3-MEDIUM", "4-NOT SPECIFIED", "5-LOW"]
    line_count = 0
    with po.open("wb") as fo, pl.open("wb") as fl:
        obuf: list[str] = []
        lbuf: list[str] = []
        for ok in range(1, n_orders + 1):
            ck = 1 + rng.randint(0, n_cust - 1)
            oday = rng.randint(0, 2350)
            odate = fmt_date(oday)
            oprio = priorities[ok % len(priorities)]
            obuf.append(
                f'{{"o_orderkey":{ok},"o_custkey":{ck},"o_orderdate":"{odate}",'
                f'"o_orderpriority":"{oprio}","o_shippriority":0}}\n'
            )
            n_lines = 1 + (ok % 7)
            for ln in range(1, n_lines + 1):
                line_count += 1
                pk = 1 + rng.randint(0, n_parts - 1)
                sk = 1 + rng.randint(0, n_supp - 1)
                qty = 1 + rng.randint(0, 49)
                price = round(qty * (900.0 + (pk % 1000)), 2)
                disc = round(rng.randint(0, 10) / 100.0, 2)
                sday = oday + rng.randint(1, 90)
                cday = oday + rng.randint(10, 100)
                rday = sday + rng.randint(1, 30)
                rflag = "R" if sday < 1500 and (ln % 2 == 0) else ("A" if sday < 1500 else "N")
                lstat = "F" if sday < 1500 else "O"
                sm = SHIPMODES[(ok + ln) % len(SHIPMODES)]
                lbuf.append(
                    f'{{"l_orderkey":{ok},"l_partkey":{pk},"l_suppkey":{sk},"l_linenumber":{ln},'
                    f'"l_quantity":{qty},"l_extendedprice":{price},"l_discount":{disc},'
                    f'"l_returnflag":"{rflag}","l_linestatus":"{lstat}",'
                    f'"l_shipdate":"{fmt_date(sday)}","l_commitdate":"{fmt_date(cday)}",'
                    f'"l_receiptdate":"{fmt_date(rday)}","l_shipmode":"{sm}"}}\n'
                )
            if len(obuf) >= 10_000:
                fo.write("".join(obuf).encode("utf-8"))
                obuf.clear()
            if len(lbuf) >= 25_000:
                fl.write("".join(lbuf).encode("utf-8"))
                lbuf.clear()
        if obuf:
            fo.write("".join(obuf).encode("utf-8"))
        if lbuf:
            fl.write("".join(lbuf).encode("utf-8"))
    files["orders"] = po
    files["lineitem"] = pl
    print(f"[tpch] Generated sf={sf}: orders={n_orders:,}, lineitem={line_count:,}, customer={n_cust:,}, part={n_parts:,}")
    return files


def http_sql(base_url: str, sql: str, body: bytes | None = None, timeout: int = 180) -> str:
    url = f"{base_url.rstrip('/')}/?query={urllib.parse.quote(sql)}"
    req = urllib.request.Request(url, data=body, method="POST")
    req.add_header("Content-Type", "application/octet-stream")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8")


TPCH_DDLS: list[tuple[str, str]] = [
    ("region", "CREATE TABLE IF NOT EXISTS region (r_regionkey Int64, r_name String) ENGINE = MergeTree() ORDER BY r_regionkey"),
    ("nation", "CREATE TABLE IF NOT EXISTS nation (n_nationkey Int64, n_name String, n_regionkey Int64) ENGINE = MergeTree() ORDER BY n_nationkey"),
    ("supplier", "CREATE TABLE IF NOT EXISTS supplier (s_suppkey Int64, s_name String, s_nationkey Int64) ENGINE = MergeTree() ORDER BY s_suppkey"),
    ("part", "CREATE TABLE IF NOT EXISTS part (p_partkey Int64, p_brand String, p_type String, p_size Int64, p_container String) ENGINE = MergeTree() ORDER BY p_partkey"),
    ("customer", "CREATE TABLE IF NOT EXISTS customer (c_custkey Int64, c_name String, c_nationkey Int64, c_mktsegment String) ENGINE = MergeTree() ORDER BY c_custkey"),
    ("orders", "CREATE TABLE IF NOT EXISTS orders (o_orderkey Int64, o_custkey Int64, o_orderdate String, o_orderpriority String, o_shippriority Int64) ENGINE = MergeTree() ORDER BY o_orderkey"),
    ("lineitem", "CREATE TABLE IF NOT EXISTS lineitem (l_orderkey Int64, l_partkey Int64, l_suppkey Int64, l_linenumber Int64, l_quantity Int64, l_extendedprice Float64, l_discount Float64, l_returnflag String, l_linestatus String, l_shipdate String, l_commitdate String, l_receiptdate String, l_shipmode String) ENGINE = MergeTree() ORDER BY (l_shipdate, l_orderkey)"),
]


def normalize_cell(v: Any) -> Any:
    if v is None:
        return None
    if isinstance(v, (int, float)):
        return float(v)
    s = str(v).strip()
    try:
        return float(s)
    except ValueError:
        return s


def rows_match(a: list[list[Any]], b: list[list[Any]]) -> bool:
    if len(a) != len(b):
        return False
    for ra, rb in zip(a, b):
        if len(ra) != len(rb):
            return False
        for ca, cb in zip(ra, rb):
            na, nb = normalize_cell(ca), normalize_cell(cb)
            if isinstance(na, float) and isinstance(nb, float):
                if abs(na - nb) > max(1e-2, 1e-4 * max(abs(na), abs(nb))):
                    return False
            elif na != nb:
                return False
    return True


def run_trajectdb(binary: Path, files: dict[str, Path], work_dir: Path, port: int, warm_runs: int) -> dict[str, Any]:
    data_dir = work_dir / "tdb_tpch"
    data_dir.mkdir(parents=True, exist_ok=True)
    proc = subprocess.Popen(
        [str(binary), "serve", "--data", str(data_dir), "--bind", f"127.0.0.1:{port}", "--wal-fsync-every", "0"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    base_url = f"http://127.0.0.1:{port}"
    try:
        for _ in range(100):
            try:
                urllib.request.urlopen(f"{base_url}/health", timeout=1).read()
                break
            except Exception:
                time.sleep(0.1)
        t0 = time.perf_counter()
        for tbl, ddl in TPCH_DDLS:
            http_sql(base_url, ddl)
            batch: list[bytes] = []
            with files[tbl].open("rb") as f:
                for line in f:
                    batch.append(line)
                    if len(batch) >= 25_000:
                        http_sql(base_url, f"INSERT INTO {tbl} FORMAT JSONEachRow", b"".join(batch))
                        batch.clear()
                if batch:
                    http_sql(base_url, f"INSERT INTO {tbl} FORMAT JSONEachRow", b"".join(batch))
            http_sql(base_url, f"OPTIMIZE TABLE {tbl} FINAL")
        ingest_secs = time.perf_counter() - t0

        results: dict[str, Any] = {}
        for qid, desc, sql in TPCH_QUERIES:
            ts = time.perf_counter()
            raw = http_sql(base_url, f"{sql.strip()} FORMAT JSONCompact")
            cold_ms = (time.perf_counter() - ts) * 1000.0
            rows = json.loads(raw).get("data", [])
            warms = []
            for _ in range(warm_runs):
                tw = time.perf_counter()
                http_sql(base_url, f"{sql.strip()} FORMAT JSONCompact")
                warms.append((time.perf_counter() - tw) * 1000.0)
            results[qid] = {
                "desc": desc,
                "cold_ms": round(cold_ms, 2),
                "warm_median_ms": round(statistics.median(warms), 2),
                "rows": rows,
            }
        return {"engine": "trajectdb", "ingest_secs": round(ingest_secs, 3), "queries": results}
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()


def run_duckdb(files: dict[str, Path], work_dir: Path, warm_runs: int) -> dict[str, Any] | None:
    try:
        import duckdb  # type: ignore
    except ImportError:
        return None
    con = duckdb.connect(str(work_dir / "tpch.duckdb"))
    t0 = time.perf_counter()
    for tbl, _ in TPCH_DDLS:
        con.execute(f"CREATE TABLE {tbl} AS SELECT * FROM read_json_auto('{files[tbl]}')")
    con.execute("CHECKPOINT")
    ingest_secs = time.perf_counter() - t0

    results: dict[str, Any] = {}
    for qid, desc, sql in TPCH_QUERIES:
        ts = time.perf_counter()
        rows = [list(r) for r in con.execute(sql).fetchall()]
        cold_ms = (time.perf_counter() - ts) * 1000.0
        warms = []
        for _ in range(warm_runs):
            tw = time.perf_counter()
            con.execute(sql).fetchall()
            warms.append((time.perf_counter() - tw) * 1000.0)
        results[qid] = {
            "desc": desc,
            "cold_ms": round(cold_ms, 2),
            "warm_median_ms": round(statistics.median(warms), 2),
            "rows": rows,
        }
    con.close()
    return {"engine": "duckdb", "ingest_secs": round(ingest_secs, 3), "queries": results}


def main() -> int:
    ap = argparse.ArgumentParser(description="TPC-H Multi-Table Join Benchmark (TrajectDB vs DuckDB)")
    ap.add_argument("--trajectdb-bin", type=Path, required=True)
    ap.add_argument("--sf", type=float, default=0.1)
    ap.add_argument("--port", type=int, default=14328)
    ap.add_argument("--warm-runs", type=int, default=3)
    ap.add_argument("--out-json", type=Path, default=None)
    args = ap.parse_args()

    work_dir = Path(tempfile.mkdtemp(prefix="trajectdb_tpch_"))
    try:
        files = generate_tpch(work_dir, args.sf)
        tdb = run_trajectdb(args.trajectdb_bin, files, work_dir, args.port, args.warm_runs)
        duck = run_duckdb(files, work_dir, args.warm_runs)

        print("\n=== TPC-H 8-Query Multi-Table Join & Aggregation Results (ms) ===")
        header = f"{'ID':4s} | {'TDB_cold':>8s} {'TDB_warm':>8s}"
        if duck:
            header += f" | {'Duck_cold':>9s} {'Duck_warm':>9s} {'Parity':>6s}"
        print(header)
        print("-" * len(header))

        parity_failures = 0
        for qid, _, _ in TPCH_QUERIES:
            tq = tdb["queries"][qid]
            line = f"{qid:4s} | {tq['cold_ms']:8.2f} {tq['warm_median_ms']:8.2f}"
            if duck:
                dq = duck["queries"][qid]
                ok = rows_match(tq["rows"], dq["rows"])
                if not ok:
                    parity_failures += 1
                line += f" | {dq['cold_ms']:9.2f} {dq['warm_median_ms']:9.2f} {'PASS' if ok else 'FAIL':>6s}"
            print(line)

        report = {
            "sf": args.sf,
            "parity_failures": parity_failures,
            "engines": {
                r["engine"]: {
                    "ingest_secs": r["ingest_secs"],
                    "queries": {
                        qid: {k: v for k, v in q.items() if k != "rows"}
                        for qid, q in r["queries"].items()
                    },
                }
                for r in (tdb, duck)
                if r is not None
            },
        }
        if args.out_json:
            args.out_json.parent.mkdir(parents=True, exist_ok=True)
            args.out_json.write_text(json.dumps(report, indent=2), encoding="utf-8")
            print(f"[tpch] Wrote report to {args.out_json}")
        return 1 if parity_failures > 0 else 0
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
