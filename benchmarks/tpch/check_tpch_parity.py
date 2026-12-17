#!/usr/bin/env python3
"""Full-result parity verifier & same-VM DuckDB comparator for `examples/tpch_bench.rs`.

Reads `--tdb-json` produced by `tpch_bench`, executes the identical 22 SQL queries (including Q11
with the exact substituted `FRACTION = 0.0001/SF` and Q15 multi-statement view query) against
DuckDB over `--parquet-dir`, verifies row-by-row parity + `max_rel_err`, optionally benchmarks
DuckDB cold/hot latencies on the same VM (`--bench-duckdb`), and writes a unified JSON report.

Opt-in fair protocol (`--fair-protocol`, see `--fair-protocol --help` and the "Fair protocol"
section of docs/benchmarks/tpch.md): repeated cold samples in fresh engine processes after an OS
page-cache drop, repeated hot samples, engine order alternated per sample, a matched timing scope
(DuckDB: execute + Arrow fetch), an optional DuckDB copy clustered on the TrajectDB sort keys, and
a per-query bootstrap confidence interval for the speedup with a WIN / LOSS / INCONCLUSIVE verdict.
Without `--fair-protocol` the behaviour below is unchanged.
"""

from __future__ import annotations

import argparse
import datetime as dt
import decimal
import json
import math
import os
import platform
import random
import shutil
import subprocess
import sys
import tempfile
import time
import traceback
import warnings
from pathlib import Path
from typing import Any

TPCH_TABLES = (
    "region",
    "nation",
    "supplier",
    "customer",
    "part",
    "partsupp",
    "orders",
    "lineitem",
)


def geomean(vals: list[float]) -> float:
    return math.exp(sum(math.log(max(v, 0.001)) for v in vals) / len(vals)) if vals else 0.0


def drop_os_caches() -> bool:
    p = Path("/proc/sys/vm/drop_caches")
    if not p.exists():
        return False
    try:
        subprocess.run(["sync"], check=False, timeout=30)
        p.write_text("3\n", encoding="utf-8")
        return True
    except OSError:
        res = subprocess.run(
            ["sudo", "-n", "sh", "-c", "sync && echo 3 > /proc/sys/vm/drop_caches"],
            capture_output=True,
            check=False,
            timeout=30,
        )
        return res.returncode == 0


class CacheDropError(RuntimeError):
    """A requested Linux page-cache drop did not succeed."""


def require_cache_drop() -> None:
    """Drop the OS page caches or raise `CacheDropError` (fail closed).

    A run that asks for `--drop-os-caches` must not fall back silently to a warm
    page cache. Otherwise the JSON would present warm DuckDB runs as cache-dropped
    cold trials.
    """
    if not drop_os_caches():
        raise CacheDropError(
            "--drop-os-caches was requested but /proc/sys/vm/drop_caches could not be written "
            "(run as root or with passwordless sudo, or omit --drop-os-caches)"
        )


def build_run_config(tdb: dict[str, Any], args: argparse.Namespace, os_cache_drops: int) -> dict[str, Any]:
    """Record the settings that decide whether the cold timings are cache-dropped trials.

    `trajectdb` is `tpch_bench`'s own `config` block (including its `drop_os_caches`
    flag), passed through unchanged. It is null when the input JSON has no such block.
    """
    return {
        "drop_os_caches": bool(args.drop_os_caches),
        "duckdb_os_cache_drops_succeeded": os_cache_drops,
        "bench_duckdb": bool(args.bench_duckdb),
        "duckdb_tries": args.tries if args.bench_duckdb else 1,
        "trajectdb": tdb.get("config"),
    }


# Per-try fields of a `tpch_bench` query record (`queries[].per_try[]`) that are copied into the
# combined report. All are optional: older reports have no `per_try`, and the process counters
# are null off Linux. `attempt` is the 0-based run index within the process.
PER_TRY_NUMBER_FIELDS = (
    "attempt",
    "run_ms",
    "minflt_delta",
    "majflt_delta",
    "read_bytes_delta",
    "rchar_delta",
    "vm_rss_kb_before",
    "vm_rss_kb_after",
)


def per_try_counters(q: dict[str, Any]) -> list[dict[str, Any]] | None:
    """Return the per-try counter fields of one `tpch_bench` query record.

    Returns None when the record has no `per_try` list. Each field in
    `PER_TRY_NUMBER_FIELDS` is optional; when present it must be a number or null. Anything
    else raises `ValueError`, so a malformed report is rejected instead of being copied. Other
    keys of a try (block cache counters, statement times) are not copied.
    """
    tries = q.get("per_try")
    if tries is None:
        return None
    qid = q.get("id", "?")
    if not isinstance(tries, list):
        raise ValueError(f"{qid}: per_try must be a list, got {type(tries).__name__}")
    out: list[dict[str, Any]] = []
    for i, t in enumerate(tries):
        if not isinstance(t, dict):
            raise ValueError(f"{qid}: per_try[{i}] must be an object, got {type(t).__name__}")
        row: dict[str, Any] = {}
        for field in PER_TRY_NUMBER_FIELDS:
            if field not in t:
                continue
            v = t[field]
            if v is not None and (isinstance(v, bool) or not isinstance(v, (int, float))):
                raise ValueError(f"{qid}: per_try[{i}].{field} must be a number or null, got {v!r}")
            row[field] = v
        out.append(row)
    return out


def norm_val(v: Any) -> Any:
    if v is None or isinstance(v, (bool, int, float, str)):
        return v
    if isinstance(v, decimal.Decimal):
        return float(v)
    if isinstance(v, (dt.date, dt.datetime)):
        return v.isoformat()
    return str(v)


def _normalize_tie_groups(rows: list[list[Any]], key_col: int) -> list[list[Any]]:
    """Sort only consecutive runs of rows that tie on `key_col` (within 1e-6).

    Preserves primary `ORDER BY` order so out-of-order rows still fail parity,
    while making exact ties on under-specified SQL `ORDER BY` clauses (such as
    TPC-H Q11's `ORDER BY value DESC` without a secondary `ps_partkey` key)
    deterministic across engines.
    """
    out: list[list[Any]] = []
    i = 0
    n = len(rows)
    while i < n:
        base = norm_val(rows[i][key_col])
        j = i + 1
        while j < n:
            cur = norm_val(rows[j][key_col])
            if isinstance(base, (int, float)) and isinstance(cur, (int, float)):
                if abs(float(base) - float(cur)) <= 1e-6:
                    j += 1
                    continue
            elif str(base) == str(cur):
                j += 1
                continue
            break
        group = rows[i:j]
        if len(group) > 1:
            group = sorted(group, key=lambda r: tuple(str(norm_val(c)) for c in r))
        out.extend(group)
        i = j
    return out


def compare_rows(
    tdb_rows: list[list[Any]],
    duck_rows: list[list[Any]],
    rel_tol: float = 1e-6,
    tie_key_col: int | None = None,
) -> tuple[bool, float, str]:
    if len(tdb_rows) != len(duck_rows):
        return False, float("inf"), f"row_count mismatch: tdb={len(tdb_rows)} vs duck={len(duck_rows)}"

    def _check(a_rows: list[list[Any]], b_rows: list[list[Any]]) -> tuple[bool, float, str]:
        max_rel_err = 0.0
        for r_idx, (tr, dr) in enumerate(zip(a_rows, b_rows)):
            if len(tr) != len(dr):
                return False, float("inf"), f"row {r_idx} col count mismatch: {len(tr)} vs {len(dr)}"
            for c_idx, (tc, dc) in enumerate(zip(tr, dr)):
                nt, nd = norm_val(tc), norm_val(dc)
                if nt is None and nd is None:
                    continue
                if isinstance(nt, (int, float)) and isinstance(nd, (int, float)) and not isinstance(nt, bool) and not isinstance(nd, bool):
                    ft, fd = float(nt), float(nd)
                    denom = max(abs(fd), 1e-12)
                    abs_err = abs(ft - fd)
                    rel_err = abs_err / denom if abs(fd) > 1e-12 else abs_err
                    if rel_err > max_rel_err:
                        max_rel_err = rel_err
                    if abs_err > max(1e-6, rel_tol * max(abs(ft), abs(fd))):
                        return False, max_rel_err, f"row {r_idx} col {c_idx}: tdb={ft} vs duck={fd} (rel_err={rel_err:.3e})"
                else:
                    st, sd = str(nt).strip(), str(nd).strip()
                    if st != sd:
                        return False, max_rel_err, f"row {r_idx} col {c_idx}: tdb={st!r} vs duck={sd!r}"
        return True, max_rel_err, "exact"

    ok, max_rel_err, note = _check(tdb_rows, duck_rows)
    if ok or tie_key_col is None:
        return ok, max_rel_err, note

    norm_tdb = _normalize_tie_groups(tdb_rows, tie_key_col)
    norm_duck = _normalize_tie_groups(duck_rows, tie_key_col)
    ok2, max_rel_err2, note2 = _check(norm_tdb, norm_duck)
    if ok2:
        return True, max_rel_err2, f"exact (equal-key tie-groups normalized on col {tie_key_col})"
    return False, max_rel_err2, note2


def exec_duckdb_query(con: Any, sql: str) -> list[list[Any]]:
    stmts = [s.strip() for s in sql.split(";") if s.strip()]
    if len(stmts) == 1:
        return [[norm_val(c) for c in r] for r in con.execute(stmts[0]).fetchall()]
    out: list[list[Any]] = []
    for st in stmts:
        head = st.split()[0].upper()
        cur = con.execute(st)
        if head in ("SELECT", "WITH"):
            out = [[norm_val(c) for c in r] for r in cur.fetchall()]
    return out


def load_duckdb_from_parquet(parquet_dir: Path, db_path: Path) -> tuple[float, int]:
    import duckdb  # type: ignore

    if db_path.exists():
        db_path.unlink()
    t0 = time.perf_counter()
    con = duckdb.connect(str(db_path))
    for tbl in TPCH_TABLES:
        tbl_dir = parquet_dir / tbl
        if tbl_dir.is_dir():
            glob = str(tbl_dir / "*.parquet")
        elif (parquet_dir / f"{tbl}.parquet").is_file():
            glob = str(parquet_dir / f"{tbl}.parquet")
        else:
            raise FileNotFoundError(f"missing parquet data for TPC-H table '{tbl}' in {parquet_dir}")
        esc = glob.replace("'", "''")
        con.execute(f"CREATE TABLE {tbl} AS SELECT * FROM read_parquet('{esc}')")
    con.execute("CHECKPOINT")
    con.close()
    load_secs = time.perf_counter() - t0
    disk_bytes = db_path.stat().st_size if db_path.exists() else 0
    return load_secs, disk_bytes


# =============================================================================
# Fair protocol (opt-in)
#
# Everything below runs only when `--fair-protocol` is passed, or the internal child flag the
# fair protocol uses to start one DuckDB sample process. `main()` dispatches on those flags
# before its own argument parser, so the legacy flow and its output are unchanged.
# =============================================================================

FAIR_PROTOCOL_FLAG = "--fair-protocol"
INTERNAL_DUCKDB_SAMPLE_FLAG = "--internal-duckdb-sample"
TPCH_QUERY_COUNT = 22
DEFAULT_FAIR_SAMPLES = 10
# Fewest samples per engine that may produce a WIN or LOSS. With fewer, the bootstrap interval
# shrinks towards one point (with one sample every resample is the same value), so a verdict
# would rest on one or two timings. 0 still means "skip this temperature".
MIN_FAIR_SAMPLES = 10
DEFAULT_HOT_WARMUPS = 1
DEFAULT_BOOTSTRAP_RESAMPLES = 10_000
MIN_BOOTSTRAP_RESAMPLES = 10_000
# Any fixed value works; it is recorded in the output so a run's intervals can be recomputed.
DEFAULT_BOOTSTRAP_SEED = 20_261_215
BOOTSTRAP_CONFIDENCE = 0.95
# Floor for a median used as a divisor, so a zero timing cannot divide by zero.
MIN_MEDIAN_MS = 1e-9
DEFAULT_SAMPLE_TIMEOUT_SECS = 1_800.0

TRAJECTDB_ENGINE = "trajectdb"
DUCKDB_DBGEN_VARIANT = "duckdb_dbgen_order"
DUCKDB_CLUSTERED_VARIANT = "duckdb_clustered"

VERDICT_WIN = "WIN"
VERDICT_LOSS = "LOSS"
VERDICT_INCONCLUSIVE = "INCONCLUSIVE"
# Used only when a DuckDB variant fails result parity for the query: such a query never counts
# as a win, whatever its timings say.
VERDICT_INVALID = "INVALID"

FEW_SAMPLES_NOTE = (
    f"fewer than {MIN_FAIR_SAMPLES} samples per engine, or --allow-few-samples: verdict forced to "
    "INCONCLUSIVE; the timing result is in timing_verdict"
)
FAIR_CACHE_DROP_MESSAGE = (
    "cannot drop the Linux page cache. Cold samples need root or passwordless sudo for: "
    "sh -c 'sync && echo 3 > /proc/sys/vm/drop_caches'. Configure that, or pass "
    "--cold-samples 0 to run hot samples only."
)

# Sort keys `tpch_bench` gives each table (`build_tpch_table_plans` in examples/tpch_bench.rs).
TRAJECTDB_SORT_KEYS: dict[str, tuple[str, ...]] = {
    "region": ("r_regionkey",),
    "nation": ("n_nationkey",),
    "supplier": ("s_suppkey",),
    "customer": ("c_custkey",),
    "part": ("p_partkey",),
    "partsupp": ("ps_partkey", "ps_suppkey"),
    "orders": ("o_orderdate", "o_orderkey"),
    "lineitem": ("l_shipdate", "l_orderkey"),
}

# Tables `tpch_bench` range-partitions on the order key, with the same boundaries for both
# (`compute_range_shard` in examples/tpch_bench.rs). `partsupp` is also range-partitioned, on
# `ps_partkey`, but that is its leading sort key, so a shard prefix would not change its order.
ORDERKEY_SHARDED_TABLES: dict[str, str] = {"orders": "o_orderkey", "lineitem": "l_orderkey"}

# `tpch_bench` flags the fair protocol sets itself on every sample process.
FAIR_RESERVED_TDB_FLAGS = frozenset({
    "--data-dir",
    "--parquet-dir",
    "--skip-load",
    "--load-only",
    "--queries",
    "--only-queries",
    "--tries",
    "--out-json",
    "--no-rows",
    "--sf",
    "--drop-os-caches",
    "-h",
    "--help",
})

# Connection methods that return a fully materialised `pyarrow.Table`, in order of preference.
ARROW_FETCH_METHODS = ("fetch_arrow_table", "to_arrow_table")

TIMING_SCOPE_TRAJECTDB = (
    "tpch_bench (examples/tpch_bench.rs, run_query_phase) times execute_tpch_sql(): "
    "TrajectDb::query() for every statement of the query (Q15: CREATE VIEW, SELECT, DROP VIEW). "
    "This covers parsing, planning, execution and materialisation of every result row as "
    "Vec<Vec<JsonValue>> (QueryResult.rows) in process memory. Not timed: process start, the "
    "data-directory size walk, TrajectDb::open (reported as open_ms), the block-cache clear, and "
    "writing the JSON report. Cold sample: --tries 1, the only run. Hot sample: "
    "--tries hot_warmups+1, the last run."
)
TIMING_SCOPE_DUCKDB = (
    "A child Python process times con.execute() for every statement of the query (Q15: CREATE "
    "VIEW, SELECT, DROP VIEW) plus one Arrow fetch of the SELECT result, which materialises every "
    "result row in a pyarrow.Table in process memory. Not timed: process start, import of duckdb "
    "and pyarrow, duckdb.connect() (reported as open_ms), and freeing the table. No conversion to "
    "Python objects happens in the child. Cold sample: the first run after connect. Hot sample: "
    "the run after hot_warmups untimed runs on the same connection."
)
TIMING_SCOPE_COMPARED = (
    "query_ms only. open_ms is reported for each engine and is not part of the verdict."
)
TIMING_SCOPE_PARITY = (
    "Untimed and separate from the samples: each DuckDB variant runs each query once with "
    "fetchall() + norm_val(), and compare_rows() checks the rows against the rows of the "
    "--tdb-json reference run."
)


class FairSetupError(RuntimeError):
    """The fair protocol cannot start (missing module, binary, directory or reference data)."""


class FairSampleError(RuntimeError):
    """A sample process failed, or returned a result that does not match the reference run."""


def sample_median(vals: list[float]) -> float:
    """Median of a non-empty sample (mean of the two middle values for an even count)."""
    if not vals:
        raise ValueError("median of an empty sample")
    s = sorted(float(v) for v in vals)
    mid = len(s) // 2
    if len(s) % 2:
        return s[mid]
    return (s[mid - 1] + s[mid]) / 2.0


def quantile_sorted(sorted_vals: list[float], q: float) -> float:
    """Quantile `q` of an ascending list, by linear interpolation between order statistics."""
    if not sorted_vals:
        raise ValueError("quantile of an empty list")
    if not 0.0 <= q <= 1.0:
        raise ValueError(f"quantile must be within [0, 1], got {q}")
    pos = (len(sorted_vals) - 1) * q
    lo = math.floor(pos)
    hi = math.ceil(pos)
    if lo == hi:
        return float(sorted_vals[lo])
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (pos - lo)


def speedup_ratio(duck_median_ms: float, tdb_median_ms: float) -> float:
    """DuckDB median / TrajectDB median: above 1.0 means TrajectDB took less time."""
    return duck_median_ms / max(tdb_median_ms, MIN_MEDIAN_MS)


def bootstrap_speedup_ci(
    duck_ms: list[float],
    tdb_ms: list[float],
    resamples: int = DEFAULT_BOOTSTRAP_RESAMPLES,
    seed: int = DEFAULT_BOOTSTRAP_SEED,
    confidence: float = BOOTSTRAP_CONFIDENCE,
) -> tuple[float, float]:
    """Percentile bootstrap interval of `median(duck_ms) / median(tdb_ms)`.

    Each engine's samples are resampled independently, with replacement, at their own sample
    size. A private `random.Random(seed)` is used, so the result depends only on the inputs and
    the seed, never on the global random state.
    """
    if not duck_ms or not tdb_ms:
        raise ValueError("bootstrap needs at least one sample per engine")
    if resamples < 1:
        raise ValueError(f"resamples must be >= 1, got {resamples}")
    if not 0.0 < confidence < 1.0:
        raise ValueError(f"confidence must be within (0, 1), got {confidence}")
    rng = random.Random(seed)
    duck = [float(v) for v in duck_ms]
    tdb = [float(v) for v in tdb_ms]
    n_duck = len(duck)
    n_tdb = len(tdb)
    ratios: list[float] = []
    for _ in range(resamples):
        d_med = sample_median(rng.choices(duck, k=n_duck))
        t_med = sample_median(rng.choices(tdb, k=n_tdb))
        ratios.append(speedup_ratio(d_med, t_med))
    ratios.sort()
    alpha = (1.0 - confidence) / 2.0
    return quantile_sorted(ratios, alpha), quantile_sorted(ratios, 1.0 - alpha)


def verdict_from_ci(ci_low: float, ci_high: float) -> str:
    """WIN if the whole interval is above 1.0, LOSS if it is below 1.0, else INCONCLUSIVE.

    There is no tolerance band: a TrajectDB loss of any size whose interval lies below 1.0 is
    a LOSS, and an interval that touches 1.0 is INCONCLUSIVE.
    """
    if ci_low > 1.0:
        return VERDICT_WIN
    if ci_high < 1.0:
        return VERDICT_LOSS
    return VERDICT_INCONCLUSIVE


def select_faster_variant(variant_samples: dict[str, list[float]], variant_order: list[str]) -> str:
    """Name of the DuckDB variant with the lowest median; a tie goes to the earlier name."""
    best_name: str | None = None
    best_median = math.inf
    for name in variant_order:
        samples = variant_samples.get(name)
        if not samples:
            continue
        med = sample_median(samples)
        if best_name is None or med < best_median:
            best_name = name
            best_median = med
    if best_name is None:
        raise ValueError("no DuckDB variant has samples")
    return best_name


def compare_query_samples(
    tdb_ms: list[float],
    duck_variant_ms: dict[str, list[float]],
    variant_order: list[str],
    resamples: int = DEFAULT_BOOTSTRAP_RESAMPLES,
    seed: int = DEFAULT_BOOTSTRAP_SEED,
) -> dict[str, Any]:
    """Medians, speedup, 95% interval and verdict of TrajectDB vs the faster DuckDB variant.

    The verdict uses the unrounded interval; the rounded figures are for the report only.
    """
    chosen = select_faster_variant(duck_variant_ms, variant_order)
    duck_ms = duck_variant_ms[chosen]
    tdb_median = sample_median(tdb_ms)
    duck_median = sample_median(duck_ms)
    ci_low, ci_high = bootstrap_speedup_ci(duck_ms, tdb_ms, resamples=resamples, seed=seed)
    return {
        "verdict": verdict_from_ci(ci_low, ci_high),
        "speedup": round(speedup_ratio(duck_median, tdb_median), 6),
        "ci95_low": round(ci_low, 6),
        "ci95_high": round(ci_high, 6),
        "trajectdb_median_ms": round(tdb_median, 3),
        "duckdb_variant": chosen,
        "duckdb_median_ms": round(duck_median, 3),
        "duckdb_variant_medians_ms": {
            name: round(sample_median(duck_variant_ms[name]), 3)
            for name in variant_order
            if duck_variant_ms.get(name)
        },
        "trajectdb_samples": len(tdb_ms),
        "duckdb_samples": len(duck_ms),
    }


def summarize_verdicts(verdicts: list[str]) -> dict[str, Any]:
    """Count verdicts. `undefeated` is true only when all 22 TPC-H queries are WIN."""
    wins = sum(1 for v in verdicts if v == VERDICT_WIN)
    losses = sum(1 for v in verdicts if v == VERDICT_LOSS)
    inconclusive = sum(1 for v in verdicts if v == VERDICT_INCONCLUSIVE)
    return {
        "queries": len(verdicts),
        "wins": wins,
        "losses": losses,
        "inconclusive": inconclusive,
        "invalid": len(verdicts) - wins - losses - inconclusive,
        "undefeated": wins == TPCH_QUERY_COUNT and len(verdicts) == TPCH_QUERY_COUNT,
    }


def verdict_forced_inconclusive(n_samples: int, allow_few_samples: bool) -> bool:
    """True when a temperature's verdicts must be INCONCLUSIVE whatever the interval says.

    That is the case for every temperature of a `--allow-few-samples` run (a smoke test), and
    for any temperature with fewer than `MIN_FAIR_SAMPLES` samples per engine.
    """
    return bool(allow_few_samples) or n_samples < MIN_FAIR_SAMPLES


def interleaved_order(engines: list[str], sample_idx: int) -> list[str]:
    """Engine run order for one sample: as listed for even samples, reversed for odd ones."""
    return list(engines) if sample_idx % 2 == 0 else list(reversed(engines))


def clustered_order_by_sql(table: str, cluster_shards: int = 0, max_orderkey: int | None = None) -> str:
    """`ORDER BY` list that loads `table` in TrajectDB's physical row order.

    With `cluster_shards < 2` this is the global `tpch_bench` sort key. With `cluster_shards >= 2`
    `orders` and `lineitem` are first grouped by the same order-key range shard `tpch_bench`
    computes (`compute_range_shard`: `min((max(key - 1, 0) * shards) / max_orderkey, shards - 1)`
    with integer division), then sorted by the sort key inside each shard.
    """
    keys = list(TRAJECTDB_SORT_KEYS[table])
    if cluster_shards >= 2 and table in ORDERKEY_SHARDED_TABLES:
        if max_orderkey is None or max_orderkey < 1:
            raise ValueError("max_orderkey >= 1 is required when cluster_shards >= 2")
        key = ORDERKEY_SHARDED_TABLES[table]
        shard = (
            f"LEAST((GREATEST(CAST({key} AS BIGINT) - 1, 0) * {int(cluster_shards)}) "
            f"// {int(max_orderkey)}, {int(cluster_shards) - 1})"
        )
        keys.insert(0, shard)
    return ", ".join(keys)


def sql_creates_view(sql: str) -> bool:
    """Same rule the legacy flow uses to open a writable DuckDB connection (Q15)."""
    return any(s.strip().upper().startswith("CREATE VIEW") for s in sql.split(";"))


def parquet_glob(parquet_dir: Path, tbl: str) -> str:
    """Parquet path or glob for `tbl`, with the same layout rules as `load_duckdb_from_parquet`."""
    tbl_dir = parquet_dir / tbl
    if tbl_dir.is_dir():
        return str(tbl_dir / "*.parquet")
    if (parquet_dir / f"{tbl}.parquet").is_file():
        return str(parquet_dir / f"{tbl}.parquet")
    raise FileNotFoundError(f"missing parquet data for TPC-H table '{tbl}' in {parquet_dir}")


def remove_duckdb_files(db_path: Path) -> None:
    """Remove a DuckDB database file and its WAL, if present."""
    for p in (db_path, Path(str(db_path) + ".wal")):
        if p.exists():
            p.unlink()


def load_duckdb_clustered_from_parquet(
    parquet_dir: Path, db_path: Path, cluster_shards: int = 0
) -> tuple[float, int, dict[str, str]]:
    """Load all 8 tables into a new DuckDB file in TrajectDB's sort order (see `clustered_order_by_sql`)."""
    import duckdb  # type: ignore

    remove_duckdb_files(db_path)
    globs = {tbl: parquet_glob(parquet_dir, tbl) for tbl in TPCH_TABLES}
    t0 = time.perf_counter()
    con = duckdb.connect(str(db_path))
    order_by: dict[str, str] = {}
    try:
        max_orderkey: int | None = None
        if cluster_shards >= 2:
            esc = globs["orders"].replace("'", "''")
            row = con.execute(f"SELECT max(o_orderkey) FROM read_parquet('{esc}')").fetchone()
            # `compute_table_max_key` in tpch_bench also clamps to >= 1.
            max_orderkey = max(int(row[0] or 0), 1)
        for tbl in TPCH_TABLES:
            esc = globs[tbl].replace("'", "''")
            ob = clustered_order_by_sql(tbl, cluster_shards, max_orderkey)
            order_by[tbl] = ob
            con.execute(f"CREATE TABLE {tbl} AS SELECT * FROM read_parquet('{esc}') ORDER BY {ob}")
        con.execute("CHECKPOINT")
    finally:
        con.close()
    load_secs = time.perf_counter() - t0
    disk_bytes = db_path.stat().st_size if db_path.exists() else 0
    return load_secs, disk_bytes, order_by


def resolve_arrow_fetch_method(con: Any) -> str:
    """First of `ARROW_FETCH_METHODS` the connection offers; resolved before any timer starts."""
    for name in ARROW_FETCH_METHODS:
        if callable(getattr(con, name, None)):
            return name
    raise RuntimeError(
        "this duckdb module has none of " + ", ".join(f"{m}()" for m in ARROW_FETCH_METHODS)
        + " on connections; the matched timing scope needs one of them"
    )


def exec_duckdb_query_arrow(con: Any, sql: str, fetch_method: str) -> Any:
    """Run `sql` and fetch the SELECT result as an Arrow table (statement rules as `exec_duckdb_query`)."""
    stmts = [s.strip() for s in sql.split(";") if s.strip()]
    if len(stmts) == 1:
        return getattr(con.execute(stmts[0]), fetch_method)()
    table = None
    for st in stmts:
        head = st.split()[0].upper()
        cur = con.execute(st)
        if head in ("SELECT", "WITH"):
            table = getattr(cur, fetch_method)()
    return table


def duckdb_sample_child_main(argv: list[str]) -> int:
    """Internal: open DuckDB in this fresh process, run one query, write the timings as JSON."""
    ap = argparse.ArgumentParser(
        prog=f"check_tpch_parity.py {INTERNAL_DUCKDB_SAMPLE_FLAG}",
        description="Internal to --fair-protocol: one DuckDB sample in a fresh process.",
    )
    ap.add_argument("--db-path", type=Path, required=True)
    ap.add_argument("--sql-file", type=Path, required=True)
    ap.add_argument("--warmups", type=int, default=0)
    ap.add_argument("--out-json", type=Path, required=True)
    args = ap.parse_args(argv)
    if args.warmups < 0:
        ap.error("--warmups must be >= 0")

    sql = args.sql_file.read_text(encoding="utf-8")
    read_only = not sql_creates_view(sql)
    # Keep warnings (e.g. a deprecated fetch name) off the timed path.
    warnings.simplefilter("ignore")
    # Both imports happen before any timer starts.
    import duckdb  # type: ignore
    import pyarrow  # type: ignore  # noqa: F401  (the Arrow fetch needs it)

    t0 = time.perf_counter()
    con = duckdb.connect(str(args.db_path), read_only=read_only)
    open_ms = (time.perf_counter() - t0) * 1000.0
    try:
        con.execute("SET enable_progress_bar = false")
        fetch_method = resolve_arrow_fetch_method(con)
        warmup_ms: list[float] = []
        for _ in range(args.warmups):
            t1 = time.perf_counter()
            table = exec_duckdb_query_arrow(con, sql, fetch_method)
            warmup_ms.append(round((time.perf_counter() - t1) * 1000.0, 3))
            del table
        t1 = time.perf_counter()
        table = exec_duckdb_query_arrow(con, sql, fetch_method)
        query_ms = (time.perf_counter() - t1) * 1000.0
        if table is None or not hasattr(table, "num_rows"):
            raise RuntimeError(f"{fetch_method}() did not return a materialised Arrow table")
        row_count = int(table.num_rows)
        del table
    finally:
        con.close()

    report = {
        "open_ms": round(open_ms, 3),
        "query_ms": round(query_ms, 3),
        "warmup_ms": warmup_ms,
        "row_count": row_count,
        "fetch_method": fetch_method,
        "read_only": read_only,
        "duckdb_version": duckdb.__version__,
    }
    args.out_json.write_text(json.dumps(report) + "\n", encoding="utf-8")
    return 0


def _unlink_quiet(path: Path) -> None:
    try:
        path.unlink()
    except FileNotFoundError:
        pass


def _stderr_tail(raw: bytes | None, limit: int = 2000) -> str:
    text = (raw or b"").decode("utf-8", errors="replace").strip()
    return text[-limit:] if text else "(no stderr)"


def tdb_sample_from_report(report: dict[str, Any], expected_sql: str, warmups: int) -> dict[str, Any]:
    """Pick the timed run out of a one-query `tpch_bench --out-json` report and check it."""
    queries = report.get("queries") or []
    if len(queries) != 1:
        raise FairSampleError(f"tpch_bench report holds {len(queries)} queries, expected 1")
    q = queries[0]
    qid = q.get("id")
    if q.get("status") != "OK":
        raise FairSampleError(f"tpch_bench {qid} status {q.get('status')}: {q.get('error')}")
    if q.get("sql") != expected_sql:
        raise FairSampleError(
            f"tpch_bench {qid} ran SQL that differs from the --tdb-json reference run "
            "(check the binary, the data directory and --sf)"
        )
    if report.get("query_cache_hits", 0) != 0:
        raise FairSampleError(f"tpch_bench {qid} reports query_cache_hits={report.get('query_cache_hits')}")
    runs = q.get("runs_ms") or []
    if len(runs) != warmups + 1:
        raise FairSampleError(f"tpch_bench {qid} returned {len(runs)} runs, expected {warmups + 1}")
    return {
        "open_ms": report.get("open_ms"),
        "query_ms": float(runs[-1]),
        "warmup_ms": [float(v) for v in runs[:-1]],
        "row_count": q.get("row_count"),
    }


def duckdb_sample_from_report(report: dict[str, Any], warmups: int) -> dict[str, Any]:
    """Check the JSON one DuckDB sample process wrote."""
    for key in ("open_ms", "query_ms", "warmup_ms", "row_count", "fetch_method"):
        if key not in report:
            raise FairSampleError(f"DuckDB sample report has no '{key}'")
    if len(report["warmup_ms"]) != warmups:
        raise FairSampleError(
            f"DuckDB sample report has {len(report['warmup_ms'])} warm-up runs, expected {warmups}"
        )
    return {
        "open_ms": float(report["open_ms"]),
        "query_ms": float(report["query_ms"]),
        "warmup_ms": [float(v) for v in report["warmup_ms"]],
        "row_count": report["row_count"],
        "fetch_method": report["fetch_method"],
    }


def run_tdb_sample(
    tdb_bin: Path,
    data_dir: Path,
    query_index: int,
    expected_sql: str,
    warmups: int,
    scale_factor: float | None,
    extra_args: list[str],
    out_path: Path,
    timeout_secs: float,
) -> dict[str, Any]:
    """One TrajectDB sample: a fresh `tpch_bench --skip-load` process for one query."""
    cmd = [
        str(tdb_bin),
        "--data-dir", str(data_dir),
        "--skip-load",
        "--queries", str(query_index),
        "--tries", str(warmups + 1),
        "--no-rows",
        "--out-json", str(out_path),
    ]
    if scale_factor is not None:
        # The reference run's resolved scale factor, so Q11's FRACTION literal is identical.
        cmd += ["--sf", repr(float(scale_factor))]
    cmd += list(extra_args)
    _unlink_quiet(out_path)
    t0 = time.perf_counter()
    try:
        res = subprocess.run(
            cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, check=False, timeout=timeout_secs
        )
    except subprocess.TimeoutExpired as exc:
        raise FairSampleError(f"tpch_bench Q{query_index:02d} timed out after {timeout_secs} s") from exc
    wall_ms = (time.perf_counter() - t0) * 1000.0
    if res.returncode != 0 or not out_path.is_file():
        raise FairSampleError(
            f"tpch_bench Q{query_index:02d} exited with status {res.returncode}: {_stderr_tail(res.stderr)}"
        )
    try:
        report = json.loads(out_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise FairSampleError(f"tpch_bench Q{query_index:02d} wrote an unreadable report: {exc}") from exc
    if not isinstance(report, dict):
        raise FairSampleError(f"tpch_bench Q{query_index:02d} report is not a JSON object")
    try:
        sample = tdb_sample_from_report(report, expected_sql, warmups)
    except (AttributeError, KeyError, TypeError, ValueError) as exc:
        raise FairSampleError(
            f"tpch_bench Q{query_index:02d} report is malformed: {type(exc).__name__}: {exc}"
        ) from exc
    sample["process_wall_ms"] = round(wall_ms, 3)
    return sample


def run_duckdb_sample(
    db_path: Path, sql_file: Path, warmups: int, out_path: Path, timeout_secs: float
) -> dict[str, Any]:
    """One DuckDB sample: a fresh Python process running this script's internal sample mode."""
    cmd = [
        sys.executable,
        str(Path(__file__).resolve()),
        INTERNAL_DUCKDB_SAMPLE_FLAG,
        "--db-path", str(db_path),
        "--sql-file", str(sql_file),
        "--warmups", str(warmups),
        "--out-json", str(out_path),
    ]
    _unlink_quiet(out_path)
    t0 = time.perf_counter()
    try:
        res = subprocess.run(
            cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, check=False, timeout=timeout_secs
        )
    except subprocess.TimeoutExpired as exc:
        raise FairSampleError(f"DuckDB sample for {sql_file.stem} timed out after {timeout_secs} s") from exc
    wall_ms = (time.perf_counter() - t0) * 1000.0
    if res.returncode != 0 or not out_path.is_file():
        raise FairSampleError(
            f"DuckDB sample for {sql_file.stem} exited with status {res.returncode}: {_stderr_tail(res.stderr)}"
        )
    try:
        report = json.loads(out_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise FairSampleError(f"DuckDB sample for {sql_file.stem} wrote an unreadable report: {exc}") from exc
    if not isinstance(report, dict):
        raise FairSampleError(f"DuckDB sample for {sql_file.stem} report is not a JSON object")
    try:
        sample = duckdb_sample_from_report(report, warmups)
    except (AttributeError, KeyError, TypeError, ValueError) as exc:
        raise FairSampleError(
            f"DuckDB sample for {sql_file.stem} report is malformed: {type(exc).__name__}: {exc}"
        ) from exc
    sample["process_wall_ms"] = round(wall_ms, 3)
    return sample


def duckdb_parity_for_variant(duckdb_mod: Any, db_path: Path, queries: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Untimed parity of one DuckDB variant against the reference rows, as in the legacy flow."""
    out: dict[str, dict[str, Any]] = {}
    for q in queries:
        sql = q["sql"]
        con = duckdb_mod.connect(str(db_path), read_only=not sql_creates_view(sql))
        try:
            duck_rows = exec_duckdb_query(con, sql)
        finally:
            con.close()
        tie_col = 1 if q["id"] == "Q11" else None
        ok, max_rel_err, note = compare_rows(q["rows"], duck_rows, tie_key_col=tie_col)
        out[q["id"]] = {
            "parity": "PASS" if ok else "FAIL",
            "max_rel_err": round(max_rel_err, 16) if math.isfinite(max_rel_err) else None,
            "parity_note": note,
        }
    return out


def read_duckdb_settings(duckdb_mod: Any, db_path: Path) -> dict[str, str]:
    """Settings a fresh DuckDB connection runs with (both sample modes use the defaults)."""
    con = duckdb_mod.connect(str(db_path), read_only=True)
    try:
        out: dict[str, str] = {}
        for name in ("threads", "memory_limit", "preserve_insertion_order"):
            try:
                out[name] = str(con.execute(f"SELECT current_setting('{name}')").fetchone()[0])
            except Exception as exc:  # noqa: BLE001  (record, do not fail the run)
                out[name] = f"unavailable: {exc}"
        return out
    finally:
        con.close()


def summarize_temperature(
    samples: dict[str, list[dict[str, Any]]],
    variants: list[str],
    parity_ok: bool,
    resamples: int,
    seed: int,
    force_inconclusive: bool = False,
) -> dict[str, Any]:
    """Statistics and raw samples for one query at one temperature.

    With `force_inconclusive` the verdict is INCONCLUSIVE and the timing result moves to
    `timing_verdict`. A parity failure still makes the verdict INVALID.
    """
    tdb_ms = [r["query_ms"] for r in samples[TRAJECTDB_ENGINE]]
    duck_ms = {v: [r["query_ms"] for r in samples[v]] for v in variants}
    block = compare_query_samples(tdb_ms, duck_ms, variants, resamples=resamples, seed=seed)
    if not parity_ok or force_inconclusive:
        block["timing_verdict"] = block["verdict"]
    if force_inconclusive:
        block["verdict"] = VERDICT_INCONCLUSIVE
        block["verdict_note"] = FEW_SAMPLES_NOTE
    if not parity_ok:
        block["verdict"] = VERDICT_INVALID
    open_medians: dict[str, float | None] = {}
    raw: dict[str, dict[str, list[Any]]] = {}
    for engine, recs in samples.items():
        opens = [r["open_ms"] for r in recs if r.get("open_ms") is not None]
        open_medians[engine] = round(sample_median(opens), 3) if opens else None
        raw[engine] = {
            "query_ms": [r["query_ms"] for r in recs],
            "open_ms": [r.get("open_ms") for r in recs],
            "process_wall_ms": [r.get("process_wall_ms") for r in recs],
            "warmup_ms": [r.get("warmup_ms", []) for r in recs],
            "position_in_sample": [r.get("position") for r in recs],
        }
    block["open_ms_median"] = open_medians
    block["samples"] = raw
    return block


def fair_summary(results: list[dict[str, Any]], parity_failures: int) -> dict[str, Any]:
    """Per-temperature verdict counts over the queries completed so far."""
    out: dict[str, Any] = {}
    for temp in ("cold", "hot"):
        blocks = [r[temp] for r in results if temp in r]
        if not blocks:
            continue
        s = summarize_verdicts([b["verdict"] for b in blocks])
        chosen: dict[str, int] = {}
        for b in blocks:
            chosen[b["duckdb_variant"]] = chosen.get(b["duckdb_variant"], 0) + 1
        s["duckdb_variant_chosen"] = chosen
        s["trajectdb_median_geomean_ms"] = round(geomean([b["trajectdb_median_ms"] for b in blocks]), 3)
        s["duckdb_median_geomean_ms"] = round(geomean([b["duckdb_median_ms"] for b in blocks]), 3)
        out[temp] = s
    out["parity_failures"] = parity_failures
    out["queries_completed"] = len(results)
    return out


def parse_env_items(items: list[str]) -> dict[str, str]:
    """`KEY=VALUE` strings (from `--env-item`) to a dict; the value may contain `=`."""
    env: dict[str, str] = {}
    for item in items:
        key, sep, value = item.partition("=")
        if not sep or not key.strip():
            raise ValueError(f"--env-item expects KEY=VALUE, got {item!r}")
        env[key.strip()] = value
    return env


def write_json_atomic(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.tmp.{os.getpid()}")
    tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def build_fair_arg_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog=f"check_tpch_parity.py {FAIR_PROTOCOL_FLAG}",
        description=(
            "Fair TPC-H protocol: TrajectDB (tpch_bench) vs DuckDB on one Linux host, with "
            "repeated cold samples in fresh processes after an OS page-cache drop, repeated hot "
            "samples, alternating engine order, a matched timing scope and a bootstrap verdict "
            "per query. Linux only for cold samples (needs root or passwordless sudo for the "
            "page-cache drop)."
        ),
    )
    ap.add_argument(FAIR_PROTOCOL_FLAG, action="store_true", help="Select this mode")
    ap.add_argument("--tdb-json", type=Path, required=True,
                    help="Reference JSON from one tpch_bench run with rows; supplies the exact SQL text and the parity rows")
    ap.add_argument("--parquet-dir", type=Path, required=True, help="Root TPC-H Parquet directory")
    ap.add_argument("--out-json", type=Path, required=True, help="Output JSON path (rewritten after each query)")
    ap.add_argument("--tdb-bin", type=Path, required=True, help="Built tpch_bench binary")
    ap.add_argument("--tdb-data-dir", type=Path, required=True,
                    help="Loaded TrajectDB data directory (the one the --tdb-json run used)")
    ap.add_argument("--duckdb-dir", type=Path, required=True,
                    help="Directory for the DuckDB database files; put it on the same disk as --tdb-data-dir")
    ap.add_argument("--cold-samples", type=int, default=DEFAULT_FAIR_SAMPLES,
                    help=f"Cold samples per query and engine (default {DEFAULT_FAIR_SAMPLES}; 0 skips cold; "
                         f"otherwise at least {MIN_FAIR_SAMPLES} unless --allow-few-samples)")
    ap.add_argument("--hot-samples", type=int, default=DEFAULT_FAIR_SAMPLES,
                    help=f"Hot samples per query and engine (default {DEFAULT_FAIR_SAMPLES}; 0 skips hot; "
                         f"otherwise at least {MIN_FAIR_SAMPLES} unless --allow-few-samples)")
    ap.add_argument("--allow-few-samples", action="store_true",
                    help=f"Smoke tests only: accept 1 to {MIN_FAIR_SAMPLES - 1} samples. Every verdict is then "
                         "INCONCLUSIVE (the timing result moves to timing_verdict) and undefeated is false")
    ap.add_argument("--hot-warmups", type=int, default=DEFAULT_HOT_WARMUPS,
                    help=f"Untimed runs before each hot sample, in the same process (default {DEFAULT_HOT_WARMUPS})")
    ap.add_argument("--duckdb-clustered", action="store_true",
                    help="Also load a DuckDB copy sorted on the tpch_bench sort keys and compare with the faster variant")
    ap.add_argument("--duckdb-cluster-shards", type=int, default=0,
                    help="With --duckdb-clustered: group orders/lineitem by the tpch_bench order-key range shard first (0 = global sort)")
    ap.add_argument("--bootstrap-resamples", type=int, default=DEFAULT_BOOTSTRAP_RESAMPLES,
                    help=f"Bootstrap resamples (default and minimum {MIN_BOOTSTRAP_RESAMPLES})")
    ap.add_argument("--bootstrap-seed", type=int, default=DEFAULT_BOOTSTRAP_SEED,
                    help=f"Bootstrap seed (default {DEFAULT_BOOTSTRAP_SEED})")
    ap.add_argument("--tdb-arg", action="append", default=[], metavar="ARG",
                    help="Extra argument for every tpch_bench sample process; repeat it, and use --tdb-arg=--flag for values starting with '-'")
    ap.add_argument("--env-item", action="append", default=[], metavar="KEY=VALUE",
                    help="Environment fact to record under 'environment' in the output (repeatable)")
    ap.add_argument("--sample-timeout-secs", type=float, default=DEFAULT_SAMPLE_TIMEOUT_SECS,
                    help=f"Timeout for one sample process (default {DEFAULT_SAMPLE_TIMEOUT_SECS:g})")
    ap.add_argument("--keep-duckdb-files", action="store_true",
                    help="Keep the DuckDB database files in --duckdb-dir after the run")
    return ap


def validate_fair_args(args: argparse.Namespace) -> list[str]:
    """Argument errors for `--fair-protocol`, as messages (empty when valid)."""
    errors: list[str] = []
    if args.cold_samples < 0 or args.hot_samples < 0:
        errors.append("--cold-samples and --hot-samples must be >= 0")
    if args.cold_samples == 0 and args.hot_samples == 0:
        errors.append("at least one of --cold-samples and --hot-samples must be > 0")
    if not getattr(args, "allow_few_samples", False):
        for name, n in (("--cold-samples", args.cold_samples), ("--hot-samples", args.hot_samples)):
            if 0 < n < MIN_FAIR_SAMPLES:
                errors.append(
                    f"{name} must be 0 (skip) or >= {MIN_FAIR_SAMPLES}, got {n} "
                    "(--allow-few-samples accepts fewer for a smoke test whose verdicts are all INCONCLUSIVE)"
                )
    if args.hot_samples > 0 and args.hot_warmups < 1:
        errors.append("--hot-warmups must be >= 1 when --hot-samples > 0 (a hot sample follows an untimed run)")
    if args.bootstrap_resamples < MIN_BOOTSTRAP_RESAMPLES:
        errors.append(f"--bootstrap-resamples must be >= {MIN_BOOTSTRAP_RESAMPLES}")
    if args.duckdb_cluster_shards < 0:
        errors.append("--duckdb-cluster-shards must be >= 0")
    if args.duckdb_cluster_shards and not args.duckdb_clustered:
        errors.append("--duckdb-cluster-shards needs --duckdb-clustered")
    if args.sample_timeout_secs <= 0:
        errors.append("--sample-timeout-secs must be > 0")
    for extra in args.tdb_arg:
        flag = extra.split("=", 1)[0]
        if flag in FAIR_RESERVED_TDB_FLAGS:
            errors.append(f"--tdb-arg {extra} is set by the fair protocol itself")
    try:
        parse_env_items(args.env_item)
    except ValueError as exc:
        errors.append(str(exc))
    return errors


def run_fair_protocol(args: argparse.Namespace) -> int:
    try:
        import duckdb  # type: ignore
    except ImportError as exc:
        raise FairSetupError("the duckdb Python module is required") from exc
    try:
        import pyarrow  # type: ignore
    except ImportError as exc:
        raise FairSetupError(
            "pyarrow is required: the matched timing scope fetches DuckDB results as Arrow tables"
        ) from exc

    try:
        tdb = json.loads(args.tdb_json.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise FairSetupError(f"cannot read --tdb-json {args.tdb_json}: {exc}") from exc
    if not isinstance(tdb, dict):
        raise FairSetupError(f"{args.tdb_json} is not a tpch_bench JSON report (top level is not an object)")
    if tdb.get("completed") is False:
        raise FairSetupError(f"{args.tdb_json} is from a tpch_bench run that did not complete")
    queries_raw = tdb.get("queries")
    if not isinstance(queries_raw, list):
        raise FairSetupError(f"{args.tdb_json} has no 'queries' list")
    queries: list[dict[str, Any]] = queries_raw
    if not queries:
        raise FairSetupError(f"{args.tdb_json} holds no queries")
    for q in queries:
        if not isinstance(q, dict):
            raise FairSetupError(f"{args.tdb_json} has a 'queries' entry that is not an object")
        if q.get("status", "OK") != "OK":
            raise FairSetupError(f"{q.get('id')} in {args.tdb_json} has status {q.get('status')}")
        if q.get("rows") is None:
            raise FairSetupError(
                f"{q.get('id')} in {args.tdb_json} has no 'rows' (re-run tpch_bench without --no-rows)"
            )
        missing = [k for k in ("index", "id", "sql", "row_count") if k not in q]
        if missing:
            raise FairSetupError(
                f"{q.get('id', '?')} in {args.tdb_json} has no " + ", ".join(repr(k) for k in missing)
            )
    if not args.tdb_bin.is_file() or not os.access(args.tdb_bin, os.X_OK):
        raise FairSetupError(f"--tdb-bin {args.tdb_bin} is not an executable file")
    if not args.tdb_data_dir.is_dir():
        raise FairSetupError(f"--tdb-data-dir {args.tdb_data_dir} is not a directory")
    try:
        args.duckdb_dir.mkdir(parents=True, exist_ok=True)
        same_device = os.stat(args.duckdb_dir).st_dev == os.stat(args.tdb_data_dir).st_dev
    except OSError as exc:
        raise FairSetupError(f"cannot prepare --duckdb-dir {args.duckdb_dir}: {exc}") from exc
    if not same_device:
        print(
            "WARNING: --duckdb-dir and --tdb-data-dir are on different filesystems; "
            "cold reads then hit different disks",
            file=sys.stderr,
            flush=True,
        )
    env = parse_env_items(args.env_item)
    scale_factor = tdb.get("scale_factor")
    tdb_extra = list(args.tdb_arg)

    os_cache_drops = 0
    if args.cold_samples > 0:
        # Fail before any loading if the drop is not possible.
        require_cache_drop()
        os_cache_drops += 1

    variants = [DUCKDB_DBGEN_VARIANT]
    if args.duckdb_clustered:
        variants.append(DUCKDB_CLUSTERED_VARIANT)
    engines = [TRAJECTDB_ENGINE, *variants]
    db_paths = {
        DUCKDB_DBGEN_VARIANT: args.duckdb_dir / "tpch_fair_dbgen_order.duckdb",
        DUCKDB_CLUSTERED_VARIANT: args.duckdb_dir / "tpch_fair_clustered.duckdb",
    }

    # Errors while loading DuckDB or checking parity are setup errors (exit 2), not parity failures.
    setup_errors: tuple[type[BaseException], ...] = (OSError, KeyError, ValueError)
    duckdb_error = getattr(duckdb, "Error", None)
    if isinstance(duckdb_error, type) and issubclass(duckdb_error, BaseException):
        setup_errors += (duckdb_error,)

    work_dir = Path(tempfile.mkdtemp(prefix="tdb_tpch_fair_"))
    created: list[Path] = []
    try:
        variant_info: dict[str, dict[str, Any]] = {}
        try:
            dbgen_path = db_paths[DUCKDB_DBGEN_VARIANT]
            remove_duckdb_files(dbgen_path)
            created.append(dbgen_path)
            print("[fair] loading DuckDB in Parquet (dbgen) order", flush=True)
            load_secs, disk_bytes = load_duckdb_from_parquet(args.parquet_dir, dbgen_path)
            variant_info[DUCKDB_DBGEN_VARIANT] = {
                "load_secs": round(load_secs, 3),
                "disk_bytes": disk_bytes,
                "order_by": None,
            }
            if args.duckdb_clustered:
                clustered_path = db_paths[DUCKDB_CLUSTERED_VARIANT]
                created.append(clustered_path)
                print("[fair] loading DuckDB clustered on the tpch_bench sort keys", flush=True)
                load_secs, disk_bytes, order_by = load_duckdb_clustered_from_parquet(
                    args.parquet_dir, clustered_path, args.duckdb_cluster_shards
                )
                variant_info[DUCKDB_CLUSTERED_VARIANT] = {
                    "load_secs": round(load_secs, 3),
                    "disk_bytes": disk_bytes,
                    "order_by": order_by,
                }
            duckdb_settings = read_duckdb_settings(duckdb, dbgen_path)

            print("[fair] parity (untimed)", flush=True)
            parity = {v: duckdb_parity_for_variant(duckdb, db_paths[v], queries) for v in variants}
            parity_failures = sum(
                1 for q in queries if any(parity[v][q["id"]]["parity"] != "PASS" for v in variants)
            )
        except setup_errors as exc:
            raise FairSetupError(
                f"DuckDB load or parity check failed: {type(exc).__name__}: {exc}"
            ) from exc

        sql_files: dict[str, Path] = {}
        for q in queries:
            f = work_dir / f"{q['id']}.sql"
            f.write_text(q["sql"], encoding="utf-8")
            sql_files[q["id"]] = f
        tdb_out = work_dir / "tdb_sample.json"
        duck_out = work_dir / "duckdb_sample.json"
        fetch_methods: set[str] = set()
        results: list[dict[str, Any]] = []

        def report(completed: bool) -> dict[str, Any]:
            return {
                "protocol": "fair_v1",
                "completed": completed,
                "benchmark": f"TPC-H SF{tdb.get('scale_factor', '?')} ({len(queries)} Queries), fair protocol",
                "scale_factor": scale_factor,
                "q11_fraction": tdb.get("q11_fraction"),
                "duckdb_version": duckdb.__version__,
                "pyarrow_version": getattr(pyarrow, "__version__", None),
                "python_version": platform.python_version(),
                "timing_scope": {
                    "trajectdb": TIMING_SCOPE_TRAJECTDB,
                    "duckdb": TIMING_SCOPE_DUCKDB,
                    "duckdb_arrow_fetch_methods": sorted(fetch_methods),
                    "compared": TIMING_SCOPE_COMPARED,
                    "parity": TIMING_SCOPE_PARITY,
                },
                "config": {
                    "cold_samples": args.cold_samples,
                    "hot_samples": args.hot_samples,
                    "hot_warmups": args.hot_warmups,
                    "cold_definition": (
                        "sync + echo 3 > /proc/sys/vm/drop_caches immediately before each sample; "
                        "each sample is a new engine process that opens the database and runs the "
                        "query once"
                    ),
                    "hot_definition": (
                        "each sample is a new engine process that opens the database, runs the "
                        "query hot_warmups times untimed, then once timed; no page-cache drop"
                    ),
                    "engine_order": (
                        "engines run in the order listed in 'engines' for even sample numbers and "
                        "in reverse order for odd sample numbers"
                    ),
                    "engines": engines,
                    "os_cache_drops_succeeded": os_cache_drops,
                    "bootstrap": {
                        "statistic": "median(DuckDB query_ms) / median(TrajectDB query_ms)",
                        "method": (
                            "percentile interval; each engine's samples resampled independently "
                            "with replacement; quantiles by linear interpolation"
                        ),
                        "resamples": args.bootstrap_resamples,
                        "seed": args.bootstrap_seed,
                        "confidence": BOOTSTRAP_CONFIDENCE,
                    },
                    "verdict_rule": (
                        "WIN if ci95_low > 1.0; LOSS if ci95_high < 1.0; otherwise INCONCLUSIVE; "
                        "no tolerance band. INVALID if any DuckDB variant fails parity on the query."
                    ),
                    "variant_rule": (
                        "per query and temperature, TrajectDB is compared with the DuckDB variant "
                        "with the lower median query_ms; a tie goes to the variant listed first"
                    ),
                    "undefeated_rule": f"wins == {TPCH_QUERY_COUNT} for that temperature",
                    "allow_few_samples": bool(args.allow_few_samples),
                    "min_samples_for_verdict": MIN_FAIR_SAMPLES,
                    "few_samples_rule": (
                        f"with --allow-few-samples, or fewer than {MIN_FAIR_SAMPLES} samples per "
                        "engine at a temperature, every verdict is INCONCLUSIVE (so undefeated is "
                        "false) and the timing result is in timing_verdict"
                    ),
                    "duckdb_clustered": bool(args.duckdb_clustered),
                    "duckdb_cluster_shards": args.duckdb_cluster_shards,
                    "duckdb_dir_same_filesystem_as_trajectdb_data": same_device,
                    "duckdb_settings": duckdb_settings,
                    "trajectdb_sf_arg": scale_factor,
                    "trajectdb_extra_args": tdb_extra,
                    "trajectdb_reference_config": tdb.get("config"),
                },
                "environment": env,
                "dataset": {
                    "total_rows": tdb.get("total_rows"),
                    "table_rows": tdb.get("table_rows"),
                },
                "trajectdb": {
                    "disk_bytes": tdb.get("disk_bytes"),
                    "segment_count": tdb.get("segment_count"),
                    "table_segments": tdb.get("table_segments"),
                },
                "duckdb_variants": variant_info,
                "summary": fair_summary(results, parity_failures),
                "queries": results,
            }

        for q in queries:
            qid = q["id"]
            parity_ok = all(parity[v][qid]["parity"] == "PASS" for v in variants)
            entry: dict[str, Any] = {
                "index": q["index"],
                "id": qid,
                "row_count": q["row_count"],
                "parity": {v: parity[v][qid] for v in variants},
            }
            if "q11_fraction" in q:
                entry["q11_fraction"] = q["q11_fraction"]
            for temp, n_samples, warmups in (
                ("cold", args.cold_samples, 0),
                ("hot", args.hot_samples, args.hot_warmups),
            ):
                if n_samples <= 0:
                    continue
                samples: dict[str, list[dict[str, Any]]] = {e: [] for e in engines}
                for s in range(n_samples):
                    for pos, engine in enumerate(interleaved_order(engines, s)):
                        if temp == "cold":
                            require_cache_drop()
                            os_cache_drops += 1
                        if engine == TRAJECTDB_ENGINE:
                            rec = run_tdb_sample(
                                args.tdb_bin, args.tdb_data_dir, int(q["index"]), q["sql"], warmups,
                                scale_factor, tdb_extra, tdb_out, args.sample_timeout_secs,
                            )
                        else:
                            rec = run_duckdb_sample(
                                db_paths[engine], sql_files[qid], warmups, duck_out, args.sample_timeout_secs
                            )
                            fetch_methods.add(rec["fetch_method"])
                        if rec.get("row_count") != q["row_count"]:
                            raise FairSampleError(
                                f"{engine} {qid} {temp} sample {s} returned {rec.get('row_count')} rows; "
                                f"the reference run returned {q['row_count']}"
                            )
                        rec["position"] = pos
                        samples[engine].append(rec)
                block = summarize_temperature(
                    samples, variants, parity_ok, args.bootstrap_resamples, args.bootstrap_seed,
                    force_inconclusive=verdict_forced_inconclusive(n_samples, args.allow_few_samples),
                )
                entry[temp] = block
                print(
                    f"  {qid} {temp}: tdb={block['trajectdb_median_ms']}ms "
                    f"duck[{block['duckdb_variant']}]={block['duckdb_median_ms']}ms "
                    f"speedup={block['speedup']} ci95=[{block['ci95_low']}, {block['ci95_high']}] "
                    f"{block['verdict']}",
                    flush=True,
                )
            results.append(entry)
            write_json_atomic(args.out_json, report(completed=False))

        final = report(completed=True)
        write_json_atomic(args.out_json, final)
        for temp in ("cold", "hot"):
            s = final["summary"].get(temp)
            if s:
                print(
                    f"[fair] {temp}: wins={s['wins']} losses={s['losses']} "
                    f"inconclusive={s['inconclusive']} invalid={s['invalid']} undefeated={s['undefeated']}",
                    flush=True,
                )
        print(f"[fair] parity failures: {parity_failures}", flush=True)
        print(f"[fair] Wrote {args.out_json}", flush=True)
        return 1 if parity_failures > 0 else 0
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)
        if not args.keep_duckdb_files:
            for p in created:
                remove_duckdb_files(p)


def fair_protocol_main(argv: list[str]) -> int:
    ap = build_fair_arg_parser()
    args = ap.parse_args(argv)
    errors = validate_fair_args(args)
    if errors:
        ap.error("; ".join(errors))
    if args.allow_few_samples:
        print(
            "WARNING: --allow-few-samples is for smoke tests only: every verdict of this run is "
            "INCONCLUSIVE (the timing result moves to timing_verdict) and undefeated is false",
            file=sys.stderr,
            flush=True,
        )
    try:
        return run_fair_protocol(args)
    except CacheDropError:
        # The legacy message names --drop-os-caches, which the fair protocol does not have.
        print(f"ERROR: {FAIR_CACHE_DROP_MESSAGE}", file=sys.stderr, flush=True)
        return 2
    except FairSetupError as exc:
        print(f"ERROR: {exc}", file=sys.stderr, flush=True)
        return 2
    except FairSampleError as exc:
        print(f"ERROR: {exc}", file=sys.stderr, flush=True)
        return 3
    except Exception as exc:  # noqa: BLE001  (exit 2, not Python's default 1, which means a parity failure)
        traceback.print_exc(file=sys.stderr)
        print(f"ERROR: unexpected {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
        return 2


def main() -> int:
    argv = sys.argv[1:]
    if argv[:1] == [INTERNAL_DUCKDB_SAMPLE_FLAG]:
        return duckdb_sample_child_main(argv[1:])
    if FAIR_PROTOCOL_FLAG in argv:
        return fair_protocol_main(argv)
    ap = argparse.ArgumentParser(description="Verify TPC-H 22-query parity against DuckDB and emit combined JSON.")
    ap.add_argument("--tdb-json", type=Path, required=True, help="JSON produced by tpch_bench")
    ap.add_argument("--parquet-dir", type=Path, required=True, help="Root TPC-H Parquet directory")
    ap.add_argument("--out-json", type=Path, default=None, help="Output combined JSON path")
    ap.add_argument("--bench-duckdb", action="store_true", help="Benchmark DuckDB cold/hot latencies on the same VM")
    ap.add_argument("--tries", type=int, default=3)
    ap.add_argument("--drop-os-caches", action="store_true")
    args = ap.parse_args()

    import duckdb  # type: ignore

    tdb = json.loads(args.tdb_json.read_text(encoding="utf-8"))
    queries = tdb["queries"]

    tmp_dir = Path(tempfile.mkdtemp(prefix="tdb_tpch_duck_"))
    db_path = tmp_dir / "tpch.duckdb"
    os_cache_drops = 0
    try:
        if args.drop_os_caches:
            require_cache_drop()
            os_cache_drops += 1
        d_load_secs, d_disk_bytes = load_duckdb_from_parquet(args.parquet_dir, db_path)

        passed = 0
        failed = 0
        d_cold_vals: list[float] = []
        d_hot_vals: list[float] = []
        t_cold_vals: list[float] = []
        t_hot_vals: list[float] = []
        cold_wins = 0
        hot_wins = 0
        combined_queries: list[dict[str, Any]] = []

        for q in queries:
            qid = q["id"]
            sql = q["sql"]
            tdb_rows = q.get("rows")
            if tdb_rows is None:
                raise SystemExit(f"ERROR: {qid} in {args.tdb_json} has no 'rows' (re-run tpch_bench without --no-rows)")
            try:
                tdb_per_try = per_try_counters(q)
            except ValueError as exc:
                raise SystemExit(f"ERROR: {args.tdb_json}: {exc}") from exc

            if args.drop_os_caches and args.bench_duckdb:
                require_cache_drop()
                os_cache_drops += 1

            con = duckdb.connect(str(db_path), read_only=not any(s.strip().upper().startswith("CREATE VIEW") for s in sql.split(";")))
            d_runs: list[float] = []
            duck_rows: list[list[Any]] = []
            tries = args.tries if args.bench_duckdb else 1
            for attempt in range(tries):
                t0 = time.perf_counter()
                res_rows = exec_duckdb_query(con, sql)
                ms = (time.perf_counter() - t0) * 1000.0
                d_runs.append(round(ms, 3))
                if attempt == 0:
                    duck_rows = res_rows
            con.close()

            tie_col = 1 if qid == "Q11" else None
            ok, max_rel_err, note = compare_rows(tdb_rows, duck_rows, tie_key_col=tie_col)
            if ok:
                passed += 1
            else:
                failed += 1

            d_cold = d_runs[0]
            d_hot = min(d_runs[1:]) if len(d_runs) >= 2 else d_cold
            t_cold = q.get("cold_ms")
            t_hot = q.get("hot_min_ms")
            d_cold_vals.append(d_cold)
            d_hot_vals.append(d_hot)
            if t_cold is not None:
                t_cold_vals.append(t_cold)
                if t_cold < d_cold:
                    cold_wins += 1
            if t_hot is not None:
                t_hot_vals.append(t_hot)
                if t_hot < d_hot:
                    hot_wins += 1

            q_out = {
                "index": q["index"],
                "id": qid,
                "row_count": q["row_count"],
                "duckdb_2_0_1": {
                    "runs_ms": d_runs,
                    "cold_ms": round(d_cold, 3),
                    "hot_min_ms": round(d_hot, 3),
                },
                "trajectdb": {
                    "runs_ms": q["runs_ms"],
                    "cold_ms": t_cold,
                    "hot_min_ms": t_hot,
                    "parity": "PASS" if ok else "FAIL",
                    "max_rel_err": round(max_rel_err, 16) if math.isfinite(max_rel_err) else None,
                    "parity_note": note,
                },
                "speedup_vs_duckdb": {
                    "cold": round(d_cold / t_cold, 3) if t_cold else None,
                    "hot_min": round(d_hot / t_hot, 3) if t_hot else None,
                },
            }
            if "q11_fraction" in q:
                q_out["q11_fraction"] = q["q11_fraction"]
            if tdb_per_try is not None:
                q_out["trajectdb"]["per_try"] = tdb_per_try
            combined_queries.append(q_out)
            print(
                f"  {qid}: rows={q['row_count']:>4d} | tdb=({t_cold},{t_hot})ms | "
                f"duck=({d_cold},{d_hot})ms | parity={'PASS' if ok else 'FAIL'} (max_rel_err={max_rel_err:.2e})",
                flush=True,
            )

        out = {
            "benchmark": f"TPC-H SF{tdb.get('scale_factor', '?')} ({len(queries)} Queries)",
            "scale_factor": tdb.get("scale_factor"),
            "q11_fraction": tdb.get("q11_fraction"),
            "duckdb_version": duckdb.__version__,
            "config": build_run_config(tdb, args, os_cache_drops),
            "dataset": {
                "total_rows": tdb.get("total_rows"),
                "table_rows": tdb.get("table_rows"),
            },
            "summary": {
                "trajectdb": {
                    "load_secs": tdb.get("load_secs"),
                    "disk_bytes": tdb.get("disk_bytes"),
                    "queries_passed": passed,
                    "queries_total": len(queries),
                    "query_cache_hits": tdb.get("query_cache_hits"),
                    "cold_sum_ms": round(sum(t_cold_vals), 3),
                    "cold_geomean_ms": round(geomean(t_cold_vals), 3),
                    "hot_min_sum_ms": round(sum(t_hot_vals), 3),
                    "hot_min_geomean_ms": round(geomean(t_hot_vals), 3),
                    "cold_wins_vs_duckdb": cold_wins,
                    "hot_wins_vs_duckdb": hot_wins,
                },
                "duckdb_2_0_1_same_vm": {
                    "load_secs": round(d_load_secs, 3),
                    "disk_bytes": d_disk_bytes,
                    "queries_passed": len(queries),
                    "queries_total": len(queries),
                    "cold_sum_ms": round(sum(d_cold_vals), 3),
                    "cold_geomean_ms": round(geomean(d_cold_vals), 3),
                    "hot_min_sum_ms": round(sum(d_hot_vals), 3),
                    "hot_min_geomean_ms": round(geomean(d_hot_vals), 3),
                },
            },
            "queries": combined_queries,
        }
        if args.out_json:
            args.out_json.parent.mkdir(parents=True, exist_ok=True)
            args.out_json.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
            print(f"[tpch_parity] Wrote {args.out_json}", flush=True)
        return 1 if failed > 0 else 0
    except CacheDropError as exc:
        print(f"ERROR: {exc}", file=sys.stderr, flush=True)
        return 2
    finally:
        import shutil
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
