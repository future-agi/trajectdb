#!/usr/bin/env python3
"""TrajectDB SearchBench ("The Hippodrome") 92-Query Harness & Oracle Checks.

Ingests otel_logs_1m/part_000.parquet into TrajectDB using the exact ClickHouse otel_logs
15-column DDL + text index spec, executes all 92 queries (Q01-Q92), checks the available results
against oracle_1m.json, and writes a detailed JSON report. Every attempt is checked, the first
mismatch is kept, and the run exits 1 when any query fails in oracle mode.
"""
from __future__ import annotations

import argparse
import datetime
import json
import math
import os
import re
import shutil
import socket
import statistics
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

BASE = Path(__file__).resolve().parent
DEFAULT_BIN = BASE.parent.parent / "target" / "release" / "trajectdb"
DEFAULT_PARQUET = BASE / "data/otel_logs_1m/part_000.parquet"
DEFAULT_QUERIES = BASE / "queries_trajectdb.sql"
DEFAULT_ORACLE = BASE / "oracle_1m.json"

# Exact upstream ClickHouse 15-column otel_logs DDL (clickhouse/create.sql)
CREATE_TABLE_DDL = """
CREATE TABLE otel_logs
(
    `Timestamp`          DateTime64(9) CODEC(Delta(8), ZSTD(1)),
    `TraceId`            String CODEC(ZSTD(1)),
    `SpanId`             String CODEC(ZSTD(1)),
    `TraceFlags`         UInt8,
    `SeverityText`       LowCardinality(String) CODEC(ZSTD(1)),
    `SeverityNumber`     UInt8,
    `ServiceName`        LowCardinality(String) CODEC(ZSTD(1)),
    `Body`               String CODEC(ZSTD(1)),
    `ResourceSchemaUrl`  LowCardinality(String) CODEC(ZSTD(1)),
    `ResourceAttributes` Map(LowCardinality(String), String) CODEC(ZSTD(1)),
    `ScopeSchemaUrl`     LowCardinality(String) CODEC(ZSTD(1)),
    `ScopeName`          String CODEC(ZSTD(1)),
    `ScopeVersion`       LowCardinality(String) CODEC(ZSTD(1)),
    `ScopeAttributes`    Map(LowCardinality(String), String) CODEC(ZSTD(1)),
    `LogAttributes`      Map(LowCardinality(String), String) CODEC(ZSTD(1)),

    INDEX text_idx(Body) TYPE text(tokenizer = 'splitByNonAlpha', preprocessor = lower(Body), support_phrase_search = 1)
)
ENGINE = MergeTree
ORDER BY (ServiceName, Timestamp)
"""

CREATE_TABLE_DDL_NO_IDX = """
CREATE TABLE otel_logs
(
    `Timestamp`          DateTime64(9) CODEC(Delta(8), ZSTD(1)),
    `TraceId`            String CODEC(ZSTD(1)),
    `SpanId`             String CODEC(ZSTD(1)),
    `TraceFlags`         UInt8,
    `SeverityText`       LowCardinality(String) CODEC(ZSTD(1)),
    `SeverityNumber`     UInt8,
    `ServiceName`        LowCardinality(String) CODEC(ZSTD(1)),
    `Body`               String CODEC(ZSTD(1)),
    `ResourceSchemaUrl`  LowCardinality(String) CODEC(ZSTD(1)),
    `ResourceAttributes` Map(LowCardinality(String), String) CODEC(ZSTD(1)),
    `ScopeSchemaUrl`     LowCardinality(String) CODEC(ZSTD(1)),
    `ScopeName`          String CODEC(ZSTD(1)),
    `ScopeVersion`       LowCardinality(String) CODEC(ZSTD(1)),
    `ScopeAttributes`    Map(LowCardinality(String), String) CODEC(ZSTD(1)),
    `LogAttributes`      Map(LowCardinality(String), String) CODEC(ZSTD(1))
)
ENGINE = MergeTree
ORDER BY (ServiceName, Timestamp)
"""


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def dir_size_bytes(path: Path) -> int:
    total = 0
    for root, _, files in os.walk(path):
        for f in files:
            p = os.path.join(root, f)
            if os.path.isfile(p):
                total += os.path.getsize(p)
    return total


def inspect_table_layout(data_dir: Path, table: str = "otel_logs") -> dict[str, Any]:
    tdir = data_dir / "custom_tables" / table
    manifest_path = tdir / "manifest.json"
    num_segments = 0
    active_seg_ids: list[int] = []
    if manifest_path.exists():
        try:
            m = json.loads(manifest_path.read_text(encoding="utf-8"))
            active_seg_ids = list(m.get("active_seg_ids", []))
            num_segments = len(active_seg_ids)
        except Exception:
            pass
    ctseg_bytes = 0
    ctidx_bytes = 0
    ctseg_files = 0
    ctidx_files = 0
    if tdir.exists():
        for p in tdir.iterdir():
            if not p.is_file():
                continue
            sz = p.stat().st_size
            if p.name.endswith(".ctseg"):
                ctseg_bytes += sz
                ctseg_files += 1
            elif p.name.endswith(".ctidx"):
                ctidx_bytes += sz
                ctidx_files += 1
    return {
        "num_segments": num_segments,
        "active_seg_ids": active_seg_ids,
        "ctseg_files": ctseg_files,
        "ctidx_files": ctidx_files,
        "ctseg_bytes": ctseg_bytes,
        "ctidx_bytes": ctidx_bytes,
        "ctseg_mib": round(ctseg_bytes / (1024 * 1024), 2),
        "ctidx_mib": round(ctidx_bytes / (1024 * 1024), 2),
    }


def read_query_cache_hits(base_url: str) -> int:
    try:
        raw = urllib.request.urlopen(f"{base_url}/metrics", timeout=5).read().decode("utf-8", errors="replace")
        for line in raw.splitlines():
            if line.startswith("trajectdb_query_cache_hits_total"):
                parts = line.split()
                if len(parts) >= 2:
                    return int(float(parts[-1]))
    except Exception:
        pass
    return 0


class ServerHandle:
    """Manages a single `trajectdb serve` subprocess with clean startup/shutdown and metrics readout."""

    def __init__(self, binary: Path, data_dir: Path, stderr_log: Path, append_log: bool = False):
        self.binary = binary
        self.data_dir = data_dir
        self.stderr_log = stderr_log
        self.port = find_free_port()
        self.base_url = f"http://127.0.0.1:{self.port}"
        mode = "ab" if append_log else "wb"
        self.stderr_fh = stderr_log.open(mode)
        self.proc = subprocess.Popen(
            [
                str(binary),
                "serve",
                "--data", str(data_dir),
                "--bind", f"127.0.0.1:{self.port}",
                "--wal-fsync-every", "0",
            ],
            stdout=subprocess.DEVNULL,
            stderr=self.stderr_fh,
        )
        for _ in range(3000):
            if self.proc.poll() is not None:
                self.close()
                raise RuntimeError(f"TrajectDB exited prematurely ({self.proc.returncode}); see {stderr_log}")
            try:
                urllib.request.urlopen(f"{self.base_url}/health", timeout=1).read()
                return
            except Exception:
                time.sleep(0.02)
        self.close()
        raise RuntimeError(f"TrajectDB failed to become healthy; see {stderr_log}")

    def close(self) -> int:
        hits = 0
        if self.proc.poll() is None:
            hits = read_query_cache_hits(self.base_url)
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        try:
            self.stderr_fh.close()
        except Exception:
            pass
        return hits


def gmean(vals: list[float]) -> float | None:
    pos = [v for v in vals if v is not None and v > 0]
    if not pos:
        return None
    return math.exp(sum(math.log(v) for v in pos) / len(pos))


def http_sql(base_url: str, sql: str, body: bytes = b"", timeout: float = 30.0) -> tuple[int, str]:
    q = urllib.parse.quote(sql)
    url = f"{base_url}/?query={q}"
    req = urllib.request.Request(url, data=body, method="POST")
    req.add_header("Content-Type", "application/octet-stream")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace")


def parse_queries_sql(path: Path) -> list[dict[str, str]]:
    out = []
    cur = None
    with path.open(encoding="utf-8") as fh:
        for raw in fh:
            line = raw.strip()
            if not line:
                continue
            m = re.match(r"^--\s*(Q\d+)\s*(.*)$", line)
            if m:
                qid = m.group(1).upper()
                meta = m.group(2).strip()
                tm = re.search(r"task=(\S+)", meta)
                fm = re.search(r"filter=(\S+)", meta)
                cur = {
                    "id": qid,
                    "task": tm.group(1) if tm else "",
                    "filter": fm.group(1) if fm else "",
                    "comment": meta,
                }
                continue
            if line.startswith("--"):
                continue
            if cur is not None:
                cur["sql"] = line.rstrip(";")
                out.append(cur)
                cur = None
    return out


def ns_to_iso(ns: int) -> str:
    sec, rem = divmod(ns, 1_000_000_000)
    dt = datetime.datetime.fromtimestamp(sec, tz=datetime.timezone.utc)
    return f"{dt.strftime('%Y-%m-%d %H:%M:%S')}.{rem:09d}"


def map_list_to_dict(pairs) -> dict[str, str]:
    if not pairs:
        return {}
    return {k: v for k, v in pairs}


def ingest_parquet(
    base_url: str,
    parquet_path: Path,
    max_rows: int | None,
    batch_size: int = 10_000,
    skip_optimize: bool = False,
) -> dict[str, Any]:
    import pyarrow.parquet as pq

    pf = pq.ParquetFile(parquet_path)
    t0 = time.perf_counter()
    ingested = 0
    cols = [
        "Timestamp", "TraceId", "SpanId", "TraceFlags", "SeverityText",
        "SeverityNumber", "ServiceName", "Body", "ResourceSchemaUrl",
        "ResourceAttributes", "ScopeSchemaUrl", "ScopeName", "ScopeVersion",
        "ScopeAttributes", "LogAttributes",
    ]
    # Avoid expanding an entire 614,400-row group of nested maps into Python
    # containers before the first INSERT. Keep at most one Arrow batch per request.
    for tbl in pf.iter_batches(batch_size=batch_size, columns=cols, use_threads=False):
        n = tbl.num_rows
        if max_rows is not None and ingested + n > max_rows:
            n = max_rows - ingested
            tbl = tbl.slice(0, n)
        if n <= 0:
            break

        ts_ns = tbl["Timestamp"].cast("int64").to_pylist()
        col_data = {c: tbl[c].to_pylist() for c in cols[1:]}

        lines = []
        for i in range(n):
            obj = {
                "Timestamp": ns_to_iso(ts_ns[i]),
                "TraceId": col_data["TraceId"][i] or "",
                "SpanId": col_data["SpanId"][i] or "",
                "TraceFlags": int(col_data["TraceFlags"][i] or 0),
                "SeverityText": col_data["SeverityText"][i] or "",
                "SeverityNumber": int(col_data["SeverityNumber"][i] or 0),
                "ServiceName": col_data["ServiceName"][i] or "",
                "Body": col_data["Body"][i] or "",
                "ResourceSchemaUrl": col_data["ResourceSchemaUrl"][i] or "",
                "ResourceAttributes": map_list_to_dict(col_data["ResourceAttributes"][i]),
                "ScopeSchemaUrl": col_data["ScopeSchemaUrl"][i] or "",
                "ScopeName": col_data["ScopeName"][i] or "",
                "ScopeVersion": col_data["ScopeVersion"][i] or "",
                "ScopeAttributes": map_list_to_dict(col_data["ScopeAttributes"][i]),
                "LogAttributes": map_list_to_dict(col_data["LogAttributes"][i]),
            }
            lines.append(json.dumps(obj, separators=(",", ":")))
        payload = ("\n".join(lines) + "\n").encode("utf-8")
        code, resp = http_sql(
            base_url,
            "INSERT INTO otel_logs FORMAT JSONEachRow",
            payload,
            timeout=120.0,
        )
        if code != 200:
            raise RuntimeError(f"INSERT batch failed (HTTP {code}): {resp[:400]}")
        ingested += n
        if ingested % 100_000 == 0 or (max_rows and ingested == max_rows):
            print(f"  ingested {ingested:,} rows ({time.perf_counter() - t0:.1f}s)...", flush=True)
        if max_rows is not None and ingested >= max_rows:
            break

    opt_s = 0.0
    if not skip_optimize:
        t_opt = time.perf_counter()
        code, resp = http_sql(base_url, "OPTIMIZE TABLE otel_logs FINAL", timeout=600.0)
        if code != 200:
            print(f"  WARN OPTIMIZE TABLE returned HTTP {code}: {resp[:300]}", flush=True)
        opt_s = time.perf_counter() - t_opt
    total_s = time.perf_counter() - t0
    return {
        "rows_ingested": ingested,
        "ingest_and_optimize_secs": round(total_s, 3),
        "optimize_secs": round(opt_s, 3),
        "optimize_skipped": skip_optimize,
        "rows_per_sec": round(ingested / max(total_s, 1e-6), 1),
    }


def _parse_ts_ns(val: Any) -> int | None:
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, int):
        return val
    s = str(val).strip()
    if not s:
        return None
    if re.fullmatch(r"-?\d+", s):
        return int(s)
    iso = s.replace(" ", "T")
    if iso.endswith("Z"):
        iso = iso[:-1] + "+00:00"
    elif "+" not in iso[10:] and "-" not in iso[10:]:
        iso = iso + "+00:00"
    if "." in iso:
        head, rest = iso.split(".", 1)
        frac = ""
        tz = ""
        for idx, ch in enumerate(rest):
            if ch.isdigit():
                frac += ch
            else:
                tz = rest[idx:]
                break
        if len(frac) > 9:
            frac = frac[:9]
        ns_sub = int(frac[6:9].ljust(3, "0")) if len(frac) > 6 else 0
        us_s = frac[:6].ljust(6, "0")
        try:
            dt = datetime.datetime.fromisoformat(f"{head}.{us_s}{tz}")
        except ValueError:
            return None
        sec = int(dt.replace(microsecond=0).timestamp())
        return sec * 1_000_000_000 + dt.microsecond * 1_000 + ns_sub
    try:
        dt = datetime.datetime.fromisoformat(iso)
    except ValueError:
        return None
    return int(dt.replace(microsecond=0).timestamp()) * 1_000_000_000 + dt.microsecond * 1_000


def _norm_group_key_part(val: Any) -> str:
    if isinstance(val, int) and abs(val) >= 1_000_000_000_000_000:
        return f"ts:{val}"
    s = str(val) if val is not None else ""
    if re.match(r"^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}", s):
        ns = _parse_ts_ns(s)
        if ns is not None:
            return f"ts:{ns}"
    return s


def verify_against_oracle(qid: str, task: str, rows: list[list[Any]], oracle_entry: dict[str, Any] | None) -> tuple[str, str]:
    if oracle_entry is None:
        return "NO_ORACLE", ""
    if task in ("count", "join"):
        if not rows or not rows[0]:
            return "MISMATCH", f"empty result, expected {oracle_entry.get('count')}"
        # A full answer is exactly one integer cell. Extra rows or columns, floats and
        # booleans are not truncated into a match. Quoted 64-bit integers are accepted.
        if len(rows) != 1 or not isinstance(rows[0], list) or len(rows[0]) != 1:
            return "MISMATCH", f"expected one scalar row, got {len(rows)} row(s)"
        cell = rows[0][0]
        if isinstance(cell, bool) or not (
            isinstance(cell, int) or (isinstance(cell, str) and re.fullmatch(r"-?\d+", cell))
        ):
            return "MISMATCH", f"non-integer count {cell!r}"
        got = int(cell)
        exp = int(oracle_entry["count"])
        if got == exp:
            return "EXACT_MATCH", f"count={got}"
        return "MISMATCH", f"got={got} expected={exp}"
    if task == "group_by":
        exp_groups_raw = oracle_entry.get("groups", {})
        exp_map: dict[str, int] = {}
        for raw_k, raw_v in exp_groups_raw.items():
            parts = raw_k.split("|") if "|" in raw_k else [raw_k]
            nk = "|".join(_norm_group_key_part(p) for p in parts)
            exp_map[nk] = int(raw_v)

        got_map: dict[str, int] = {}
        got_seq: list[tuple[str, int]] = []
        for r in rows:
            if len(r) < 2:
                return "MISMATCH", f"malformed group_by row {r}"
            nk = "|".join(_norm_group_key_part(k) for k in r[:-1])
            cnt = int(r[-1])
            if nk in got_map:
                return "MISMATCH", f"duplicate group key {nk!r}"
            got_map[nk] = cnt
            got_seq.append((nk, cnt))

        if got_map != exp_map:
            return (
                "MISMATCH",
                f"group map mismatch: got_groups={len(got_map)} exp_groups={len(exp_map)} "
                f"got={list(got_map.items())[:5]} exp={list(exp_map.items())[:5]}",
            )

        desc = oracle_entry.get("description", "")
        ordered_rows = oracle_entry.get("ordered_rows")
        if ordered_rows and "no order by" not in desc.lower():
            exp_seq: list[tuple[str, int]] = []
            for ent in ordered_rows:
                nk = "|".join(_norm_group_key_part(k) for k in ent["keys"])
                exp_seq.append((nk, int(ent["count"])))
            if [c for _, c in got_seq] != [c for _, c in exp_seq]:
                return (
                    "MISMATCH",
                    f"group order mismatch: got={got_seq[:5]} exp={exp_seq[:5]}",
                )
            # When counts are strictly unique (no ties), require exact key order too
            idx = 0
            while idx < len(exp_seq):
                j = idx + 1
                while j < len(exp_seq) and exp_seq[j][1] == exp_seq[idx][1]:
                    j += 1
                if {k for k, _ in got_seq[idx:j]} != {k for k, _ in exp_seq[idx:j]}:
                    return (
                        "MISMATCH",
                        f"group key order mismatch in slice [{idx}:{j}]: got={got_seq[idx:j]} exp={exp_seq[idx:j]}",
                    )
                idx = j
        return "EXACT_MATCH", f"groups={len(rows)}"
    # top_k/recent oracles hold at most the first 5 rows, and the unordered `LIMIT` recent queries
    # (Q76-Q83) hold only a row count. What is compared:
    #   top_k  : row count, then the timestamp (nanoseconds) and service of the first 5 rows, plus a
    #            non-empty third column (Body). The oracle also stores each top-5 row's row_id and
    #            BM25 score, but the queries select only (Timestamp, ServiceName, Body), so row_id
    #            and BM25 are not compared. Rows after the fifth are not in the oracle.
    #   recent : row count, then whichever the oracle stores of the first 5 timestamps (microsecond
    #            precision), the first 5 services and the last timestamp. Middle rows are not compared.
    # Those checks cannot prove the full result, so they never report EXACT_MATCH:
    #   TOP5_MATCH    = row count + the compared top-5 (and last-row) values matched
    #   ROWCOUNT_ONLY = oracle stores no row-level values; only the row count matched
    # Any difference in what IS compared is still MISMATCH.
    if task == "top_k":
        exp_rows = int(oracle_entry["rows"])
        if len(rows) != exp_rows:
            return "MISMATCH", f"got_rows={len(rows)} expected_rows={exp_rows}"
        top5 = oracle_entry.get("top5") or []
        if not top5:
            return "ROWCOUNT_ONLY", f"rows={len(rows)} (oracle has no row-level values; rows not verified)"
        if len(rows) < len(top5):
            return "MISMATCH", f"fewer rows ({len(rows)}) than oracle top5 ({len(top5)})"
        for i, exp_item in enumerate(top5):
            r = rows[i]
            if len(r) < 3:
                return "MISMATCH", f"row {i} has <3 columns: {r}"
            got_ns = _parse_ts_ns(r[0])
            exp_ns = int(exp_item["timestamp_ns"])
            got_svc = str(r[1])
            exp_svc = str(exp_item["service"])
            if got_ns != exp_ns or got_svc != exp_svc or not str(r[2]):
                return (
                    "MISMATCH",
                    f"top5[{i}] mismatch: got=({got_ns}, {got_svc!r}) expected=({exp_ns}, {exp_svc!r})",
                )
        return (
            "TOP5_MATCH",
            f"rows={len(rows)},top{len(top5)}=timestamp+service (rows after {len(top5)} not in oracle; "
            "oracle row_id/bm25 not compared, the query does not return them)",
        )
    if task == "recent":
        exp_rows = int(oracle_entry["rows"])
        if len(rows) != exp_rows:
            return "MISMATCH", f"got_rows={len(rows)} expected_rows={exp_rows}"
        top5_ts = oracle_entry.get("top5_timestamps")
        top5_svc = oracle_entry.get("top5_services")
        last_ts = oracle_entry.get("last_timestamp")
        if not top5_ts and not last_ts:
            return "ROWCOUNT_ONLY", f"rows={len(rows)} (oracle has no row-level values; rows not verified)"
        if top5_ts:
            if len(rows) < len(top5_ts):
                return "MISMATCH", f"fewer rows ({len(rows)}) than oracle top5_timestamps ({len(top5_ts)})"
            for i, exp_ts in enumerate(top5_ts):
                r = rows[i]
                if len(r) < 2:
                    return "MISMATCH", f"recent row {i} has <2 columns: {r}"
                got_ns = _parse_ts_ns(r[0])
                exp_ns = _parse_ts_ns(exp_ts)
                if got_ns is None or exp_ns is None or (got_ns // 1000) != (exp_ns // 1000):
                    return "MISMATCH", f"recent top5_ts[{i}] mismatch: got={r[0]!r} exp={exp_ts!r}"
                if top5_svc and i < len(top5_svc) and str(r[1]) != str(top5_svc[i]):
                    return "MISMATCH", f"recent top5_svc[{i}] mismatch: got={r[1]!r} exp={top5_svc[i]!r}"
        if last_ts and rows:
            got_last = _parse_ts_ns(rows[-1][0])
            exp_last = _parse_ts_ns(last_ts)
            if got_last is None or exp_last is None or (got_last // 1000) != (exp_last // 1000):
                return "MISMATCH", f"recent last_timestamp mismatch: got={rows[-1][0]!r} exp={last_ts!r}"
        return (
            "TOP5_MATCH",
            f"rows={len(rows)},top{len(top5_ts or [])}=timestamp+service,last_timestamp={'yes' if last_ts else 'no'} "
            "(middle rows not in oracle)",
        )
    return "OK", f"rows={len(rows)}"


def run_oracle_self_test(oracle_path: Path) -> None:
    oracle = json.loads(oracle_path.read_text(encoding="utf-8"))["queries"]

    # Positive + negative mutation checks on Q54 (ordered group_by)
    q54_rows = [["error", 125916], ["info", 10102], ["warn", 1083], ["trace", 15]]
    st, _ = verify_against_oracle("Q54", "group_by", q54_rows, oracle["Q54"])
    assert st == "EXACT_MATCH", f"expected Q54 exact match, got {st}"
    q54_swapped_keys = [["info", 125916], ["error", 10102], ["warn", 1083], ["trace", 15]]
    st_bad1, _ = verify_against_oracle("Q54", "group_by", q54_swapped_keys, oracle["Q54"])
    assert st_bad1 == "MISMATCH", f"swapped Q54 group keys must fail, got {st_bad1}"
    q54_wrong_order = [["info", 10102], ["error", 125916], ["warn", 1083], ["trace", 15]]
    st_bad2, _ = verify_against_oracle("Q54", "group_by", q54_wrong_order, oracle["Q54"])
    assert st_bad2 == "MISMATCH", f"wrong Q54 order must fail, got {st_bad2}"

    # Positive minute timestamp normalization check on Q61
    st61, _ = verify_against_oracle("Q61", "group_by", [[1758585600000000000, 101481]], oracle["Q61"])
    assert st61 == "EXACT_MATCH", f"expected Q61 exact match, got {st61}"

    # Positive + negative mutation checks on Q33 (top_k)
    q33_top5 = oracle["Q33"]["top5"]
    q33_rows = [[str(item["timestamp_ns"]), item["service"], "Charge request received."] for item in q33_top5]
    q33_rows.extend([["1758585600001000000", "payment", "Charge request received."]] * (100 - len(q33_top5)))
    st33, _ = verify_against_oracle("Q33", "top_k", q33_rows, oracle["Q33"])
    # The oracle stores only the top 5 rows, so a passing top_k check is TOP5_MATCH, never EXACT_MATCH.
    assert st33 == "TOP5_MATCH", f"expected Q33 TOP5_MATCH, got {st33}"
    q33_bad = [list(r) for r in q33_rows]
    q33_bad[0][1] = "wrong_service"
    st33_bad, _ = verify_against_oracle("Q33", "top_k", q33_bad, oracle["Q33"])
    assert st33_bad == "MISMATCH", f"mutated Q33 top5 service must fail, got {st33_bad}"
    q33_arbitrary = [["1", "x", "y"]] * 100
    st33_arb, _ = verify_against_oracle("Q33", "top_k", q33_arbitrary, oracle["Q33"])
    assert st33_arb == "MISMATCH", f"100 arbitrary Q33 rows must fail, got {st33_arb}"
    q33_rev = list(reversed(q33_rows))
    st33_rev, _ = verify_against_oracle("Q33", "top_k", q33_rev, oracle["Q33"])
    assert st33_rev == "MISMATCH", f"reversed Q33 rows must fail, got {st33_rev}"

    # Positive + negative mutation checks on Q68 (recent ordered)
    q68_rows = [
        [oracle["Q68"]["top5_timestamps"][i], oracle["Q68"]["top5_services"][i], "warn", "msg"]
        for i in range(5)
    ]
    q68_rows.extend([["2025-09-23T00:00:01.700000+00:00", "checkout", "warn", "msg"]] * 94)
    q68_rows.append([oracle["Q68"]["last_timestamp"], "checkout", "warn", "msg"])
    st68, _ = verify_against_oracle("Q68", "recent", q68_rows, oracle["Q68"])
    assert st68 == "TOP5_MATCH", f"expected Q68 TOP5_MATCH, got {st68}"
    q68_bad = [list(r) for r in q68_rows]
    q68_bad[-1][0] = "2025-09-23T00:00:01.000000+00:00"
    st68_bad, _ = verify_against_oracle("Q68", "recent", q68_bad, oracle["Q68"])
    assert st68_bad == "MISMATCH", f"mutated Q68 last_timestamp must fail, got {st68_bad}"
    q68_bad_ts = [list(r) for r in q68_rows]
    q68_bad_ts[0][0] = "2025-09-23T00:00:01.7x"
    st68_bad_ts, _ = verify_against_oracle("Q68", "recent", q68_bad_ts, oracle["Q68"])
    assert st68_bad_ts == "MISMATCH", f"malformed Q68 timestamp must fail, got {st68_bad_ts}"

    # Unordered recent queries (Q76-Q83) have a row-count-only oracle. Arbitrary rows of the
    # right count must NOT report EXACT_MATCH (only ROWCOUNT_ONLY); a wrong count is still MISMATCH.
    count_only_ids = [
        qid
        for qid, ent in oracle.items()
        if ent.get("task") in ("recent", "top_k")
        and not ent.get("top5")
        and not ent.get("top5_timestamps")
        and not ent.get("last_timestamp")
    ]
    assert count_only_ids, "expected at least one row-count-only recent/top_k oracle entry (Q76-Q83)"
    assert "Q76" in count_only_ids, f"Q76 must be a row-count-only oracle entry, got {count_only_ids}"
    for qid in count_only_ids:
        ent = oracle[qid]
        n = int(ent["rows"])
        arbitrary = [["1", "x", "y", "z"]] * n
        st_any, _ = verify_against_oracle(qid, ent["task"], arbitrary, ent)
        assert st_any == "ROWCOUNT_ONLY", f"{qid}: arbitrary rows with a count-only oracle must be ROWCOUNT_ONLY, got {st_any}"
        st_short, _ = verify_against_oracle(qid, ent["task"], arbitrary[: max(n - 1, 0)], ent)
        assert st_short == "MISMATCH", f"{qid}: wrong row count must fail, got {st_short}"

    # Across the whole oracle, EXACT_MATCH is reachable only for tasks whose oracle stores the
    # full answer (count/join value, group_by key->count map).
    for qid, ent in oracle.items():
        if ent.get("task") in ("recent", "top_k"):
            n = int(ent["rows"])
            st_any, _ = verify_against_oracle(qid, ent["task"], [["1", "x", "y", "z"]] * n, ent)
            assert st_any != "EXACT_MATCH", f"{qid}: top_k/recent must never report EXACT_MATCH, got {st_any}"
    print("SEARCHBENCH_ORACLE_SELF_TEST_OK")


def main():
    ap = argparse.ArgumentParser(
        description="TrajectDB SearchBench 92-Query Harness & Oracle Checks"
    )
    ap.add_argument("--binary", type=Path, default=DEFAULT_BIN)
    ap.add_argument("--parquet", type=Path, default=DEFAULT_PARQUET)
    ap.add_argument("--queries", type=Path, default=DEFAULT_QUERIES)
    ap.add_argument("--oracle", type=Path, default=DEFAULT_ORACLE)
    ap.add_argument("--no-oracle", action="store_true", help="skip oracle verification (e.g. for 10M slice without 10M oracle JSON)")
    ap.add_argument("--data-dir", type=Path, default=BASE / "data/trajectdb_baseline_1m")
    ap.add_argument("--reuse-data", action="store_true", help="skip ingest if data-dir already exists")
    ap.add_argument("--skip-optimize", action="store_true", help="skip OPTIMIZE TABLE FINAL after ingest (keeps multi-segment layout)")
    ap.add_argument("--batch-size", type=int, default=10_000, help="rows per HTTP JSONEachRow INSERT batch")
    ap.add_argument("--max-rows", type=int, default=None)
    ap.add_argument("--timeout", type=float, default=15.0)
    ap.add_argument("--tries", type=int, default=1, help="tries per query per round (Try 1 = cold after restart, Tries 2..N = hot)")
    ap.add_argument("--rounds", type=int, default=1, help="number of full Q01-Q92 rounds (takes per-try median across rounds)")
    ap.add_argument(
        "--disable-query-cache",
        action="store_true",
        help="prepend a unique SQL comment to every query execution so TrajectDB HTTP query_cache never hits (verified via /metrics)",
    )
    ap.add_argument(
        "--cold-restart",
        action="store_true",
        help="SearchBench protocol: restart trajectdb serve before EVERY query + --disable-query-cache (Try 1 = process-cold, Tries 2..N = uncached hot)",
    )
    ap.add_argument(
        "--cold-every",
        choices=("none", "round", "query", "try"),
        default=None,
        help="server restart granularity: none (legacy single process), round (restart per round), query (restart per query), try (restart before every single try)",
    )
    ap.add_argument("--out-json", "--out", dest="out_json", type=Path, default=BASE / "baseline_trajectdb_1m.json")
    ap.add_argument("--self-test-oracle", action="store_true", help="verify oracle matching and negative mutation tests on oracle_1m.json and exit")
    args = ap.parse_args()

    if args.self_test_oracle:
        run_oracle_self_test(args.oracle)
        return

    cold_every = args.cold_every if args.cold_every is not None else ("query" if args.cold_restart else "none")
    disable_query_cache = bool(args.disable_query_cache or args.cold_restart or cold_every == "try")

    queries = parse_queries_sql(args.queries)
    oracle = None
    if not args.no_oracle and args.max_rows is None and args.oracle.exists():
        oracle = json.loads(args.oracle.read_bytes())

    if oracle is not None and any(oracle["queries"].get(q["id"]) is None for q in queries):
        ap.error("oracle is missing requested queries")

    fresh = not (args.reuse_data and args.data_dir.exists())
    if fresh:
        if args.data_dir.exists():
            shutil.rmtree(args.data_dir)
        args.data_dir.mkdir(parents=True)

    stderr_log = args.data_dir / "trajectdb.stderr.log"
    srv: ServerHandle | None = None
    total_query_cache_hits = 0
    nonce = int(time.time() * 1000)

    def restart_server(append_log: bool = True) -> ServerHandle:
        nonlocal srv, total_query_cache_hits
        if srv is not None:
            total_query_cache_hits += srv.close()
            srv = None
        srv = ServerHandle(args.binary, args.data_dir, stderr_log, append_log=append_log)
        return srv

    try:
        srv = restart_server(append_log=False)

        ddl_info: dict[str, Any] = {}
        ingest_info: dict[str, Any] = {}
        if fresh:
            code, resp = http_sql(srv.base_url, CREATE_TABLE_DDL)
            ddl_info["exact_ddl_with_text_index_status"] = code
            ddl_info["exact_ddl_with_text_index_resp"] = resp[:300]
            if code != 200:
                print(f"NOTE: Exact DDL with text index returned HTTP {code}: {resp[:200]}", flush=True)
                code2, resp2 = http_sql(srv.base_url, CREATE_TABLE_DDL_NO_IDX)
                ddl_info["fallback_ddl_no_index_status"] = code2
                ddl_info["fallback_ddl_no_index_resp"] = resp2[:300]
                if code2 != 200:
                    raise RuntimeError(f"Fallback CREATE TABLE failed ({code2}): {resp2}")
            else:
                print("OK: Exact ClickHouse CREATE TABLE otel_logs WITH INDEX text_idx(Body) TYPE text(...) succeeded!", flush=True)

            print(f"Ingesting parquet ({args.max_rows or 'all'} rows, batch_size={args.batch_size})...", flush=True)
            ingest_info = ingest_parquet(
                srv.base_url,
                args.parquet,
                args.max_rows,
                batch_size=args.batch_size,
                skip_optimize=args.skip_optimize,
            )
            print(f"Ingest complete: {ingest_info}", flush=True)

        # Verify table row count (use unique comment if query cache is disabled)
        cnt_sql = f"/* sb_rowcount_{nonce} */ SELECT count() FROM otel_logs FORMAT JSONCompact" if disable_query_cache else "SELECT count() FROM otel_logs FORMAT JSONCompact"
        code, resp = http_sql(srv.base_url, cnt_sql)
        row_count_check = json.loads(resp)["data"][0][0] if code == 200 else f"ERR {code}: {resp[:120]}"
        if oracle is not None and str(row_count_check) != str(oracle["row_count"]):
            raise RuntimeError(
                f"table row count {row_count_check!r} does not match the oracle dataset ({oracle['row_count']} rows)"
            )
        stored_bytes = dir_size_bytes(args.data_dir)
        layout = inspect_table_layout(args.data_dir)
        print(
            f"Table row count check: {row_count_check} | Data dir size: {stored_bytes / (1024*1024):.2f} MiB "
            f"| segments={layout['num_segments']} (ctseg={layout['ctseg_mib']} MiB, ctidx={layout['ctidx_mib']} MiB)",
            flush=True,
        )
        print(
            f"Execution mode: cold_every={cold_every} | disable_query_cache={disable_query_cache} "
            f"| rounds={args.rounds} | tries={args.tries} | os_page_cache_dropped=False",
            flush=True,
        )

        # If fresh ingest warmed the server and any cold restart mode is requested, close before round 0.
        if fresh and cold_every != "none":
            total_query_cache_hits += srv.close()
            srv = None

        per_q_rounds: dict[str, list[list[float]]] = {q["id"]: [] for q in queries}
        per_q_meta: dict[str, dict[str, Any]] = {}

        for r_idx in range(args.rounds):
            if args.rounds > 1:
                print(f"\n--- Round {r_idx + 1}/{args.rounds} ---", flush=True)
            if cold_every == "round" or (cold_every == "none" and srv is None):
                srv = restart_server(append_log=True)

            for q in queries:
                qid = q["id"]
                sql = q["sql"]
                task = q["task"]
                if cold_every == "query":
                    srv = restart_server(append_log=True)

                timings: list[float] = []
                status_kind = ""
                detail = ""
                http_code = None
                raw_err = ""
                rows_data = None

                for attempt in range(args.tries):
                    if cold_every == "try":
                        srv = restart_server(append_log=True)
                    assert srv is not None
                    exec_sql = (
                        f"/* sb_nocache_{qid}_r{r_idx}_t{attempt}_{nonce} */ {sql} FORMAT JSONCompact"
                        if disable_query_cache
                        else f"{sql} FORMAT JSONCompact"
                    )
                    t0 = time.perf_counter()
                    try:
                        code, body = http_sql(srv.base_url, exec_sql, timeout=args.timeout)
                        dt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                        http_code = code
                        if code == 200:
                            parsed = json.loads(body)
                            rows_data = parsed.get("data", [])
                            timings.append(dt_ms)
                            # Check every attempt outside the timed interval. A later successful
                            # attempt or round must never replace an earlier mismatch.
                            o_ent = oracle["queries"].get(qid) if oracle else None
                            try:
                                status_kind, detail = verify_against_oracle(qid, task, rows_data, o_ent)
                            except (ValueError, TypeError, KeyError, IndexError, OverflowError):
                                status_kind, detail = "MISMATCH", "invalid result or oracle fields"
                            if status_kind == "MISMATCH":
                                break
                        else:
                            raw_err = body.strip()[:300]
                            if "parse" in raw_err.lower() or "syntax" in raw_err.lower() or "expected" in raw_err.lower() or "unexpected" in raw_err.lower():
                                status_kind = "PARSE_ERROR"
                            else:
                                status_kind = "EXEC_ERROR"
                            break
                    except (TimeoutError, socket.timeout, urllib.error.URLError) as e:
                        status_kind = "TIMEOUT"
                        raw_err = str(e)[:200]
                        break

                per_q_rounds[qid].append(timings)
                # Keep the latest round's metadata (or first failure if any round failed)
                prev = per_q_meta.get(qid)
                if prev is None or prev["status"] in ("EXACT_MATCH", "TOP5_MATCH", "ROWCOUNT_ONLY", "NO_ORACLE"):
                    meta_entry: dict[str, Any] = {
                        "id": qid,
                        "task": task,
                        "filter": q["filter"],
                        "status": status_kind,
                        "detail": detail,
                        "http_code": http_code,
                        "error": raw_err,
                        "returned_rows": len(rows_data) if rows_data is not None else None,
                        "sample_row": rows_data[0] if rows_data else None,
                    }
                    if rows_data and oracle is not None and task in ("recent", "top_k"):
                        # Persist only timestamp/service samples. Bodies stay out of the report.
                        sample = [row[:2] for row in rows_data[:5] if isinstance(row, list)]
                        meta_entry["sample_row"] = sample[0] if sample else None
                        meta_entry["top5_rows"] = sample
                        if task == "recent" and isinstance(rows_data[-1], list) and rows_data[-1]:
                            meta_entry["last_timestamp"] = rows_data[-1][0]
                    elif rows_data is not None and task == "group_by" and len(rows_data) <= 200:
                        meta_entry["group_rows"] = rows_data
                    elif rows_data is not None and task in ("recent", "top_k"):
                        meta_entry["top5_rows"] = rows_data[:5]
                    per_q_meta[qid] = meta_entry

                if timings:
                    if len(timings) >= 2:
                        tag_str = f"{timings[0]:6.2f}ms (t2..={','.join(f'{x:.2f}' for x in timings[1:])})"
                    else:
                        tag_str = f"{timings[0]:7.2f}ms"
                else:
                    tag_str = f"{status_kind:>9s}"
                err_snip = f" | {raw_err[:90]}" if raw_err else f" | {detail}"
                print(f"  {qid} [{task:8s}] {tag_str} {status_kind:<12s}{err_snip}", flush=True)

        # Close active server to capture final query_cache_hits_total
        if srv is not None:
            total_query_cache_hits += srv.close()
            srv = None

        if disable_query_cache and total_query_cache_hits > 0:
            raise RuntimeError(
                f"INVARIANT VIOLATION: --disable-query-cache was set but server reported "
                f"trajectdb_query_cache_hits_total={total_query_cache_hits}!"
            )

        results: dict[str, Any] = {}
        # EXACT_MATCH = full answer compared; TOP5_MATCH / ROWCOUNT_ONLY = partial oracle, never "exact".
        summary = {
            "EXACT_MATCH": 0,
            "TOP5_MATCH": 0,
            "ROWCOUNT_ONLY": 0,
            "MISMATCH": 0,
            "PARSE_ERROR": 0,
            "EXEC_ERROR": 0,
            "TIMEOUT": 0,
            "OK": 0,
            "NO_ORACLE": 0,
        }
        cold_vals: list[float] = []
        hot_vals: list[float] = []

        for q in queries:
            qid = q["id"]
            meta = per_q_meta[qid]
            r_lists = per_q_rounds[qid]
            summary[meta["status"]] = summary.get(meta["status"], 0) + 1

            # Per-try median across rounds
            max_t = max((len(rl) for rl in r_lists), default=0)
            med_timings: list[float] = []
            for ti in range(max_t):
                vals = [rl[ti] for rl in r_lists if len(rl) > ti]
                if vals:
                    med_timings.append(round(float(statistics.median(vals)), 2))

            cold_ms = med_timings[0] if med_timings else None
            if cold_every == "try":
                cold_ms = round(float(statistics.median(med_timings)), 2) if med_timings else None
                hot_ms = None
            else:
                hot_ms = round(min(med_timings[1:]), 2) if len(med_timings) >= 2 else None

            if cold_ms is not None:
                cold_vals.append(cold_ms)
            if hot_ms is not None:
                hot_vals.append(hot_ms)

            entry = dict(meta)
            entry["timings_ms"] = med_timings
            entry["cold_ms"] = cold_ms
            entry["hot_ms"] = hot_ms
            if args.rounds > 1:
                entry["rounds_timings_ms"] = r_lists
            results[qid] = entry

        cold_gm = gmean(cold_vals)
        hot_gm = gmean(hot_vals)
        report = {
            "binary": str(args.binary),
            "parquet": str(args.parquet),
            "row_count": row_count_check,
            "storage_backend": "local_disk",
            "stored_bytes": stored_bytes,
            "stored_mib": round(stored_bytes / (1024 * 1024), 2),
            "layout": layout,
            "benchmark_config": {
                "cold_restart_mode": cold_every,
                "query_cache_disabled": disable_query_cache,
                "query_cache_hits_observed": total_query_cache_hits,
                "os_page_cache_dropped": False,
                "tries": args.tries,
                "rounds": args.rounds,
            },
            "geomean_ms": {
                "all_92_cold": round(cold_gm, 2) if cold_gm is not None else None,
                "all_92_hot": round(hot_gm, 2) if hot_gm is not None else None,
            },
            "ddl": ddl_info,
            "ingest": ingest_info,
            "summary": summary,
            "results": results,
        }
        args.out_json.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"\n=== SUMMARY ({args.out_json}) ===")
        print(json.dumps(summary, indent=2))
        print(
            f"Query cache hits observed: {total_query_cache_hits} | "
            f"92-query geomean: cold={report['geomean_ms']['all_92_cold']} ms, "
            f"hot={report['geomean_ms']['all_92_hot']} ms",
            flush=True,
        )
        if oracle is not None and any(
            summary[key] for key in ("MISMATCH", "PARSE_ERROR", "EXEC_ERROR", "TIMEOUT")
        ):
            raise SystemExit(1)
    finally:
        if srv is not None:
            srv.close()


if __name__ == "__main__":
    main()
