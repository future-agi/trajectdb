#!/usr/bin/env python3
"""Deterministic ClickBench 100M scorecard table verifier & generator.

Reads either:
  - the combined head-to-head artifact (`benchmarks/clickbench/gcp_100m_c4a_standard_16.json`), OR
  - a raw JSON report produced by `examples/clickbench_100m.rs --verify-duckdb-parquet ... --out-json ...`

and renders (or `--check` verifies) the per-query ClickBench markdown table without hand edits.

Both modes first check that the query identifiers are distinct members of Q00-Q42 and that the
parity summary agrees with the per-query verdicts. `--check` then requires the scorecard to hold
exactly one copy of the rendered table, row for row.
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path

ACCEPTED_VERDICTS = frozenset({"EXACT", "TIE_BREAK_MATCH", "UNORDERED_LIMIT_MATCH"})
ALL_VERDICTS = ACCEPTED_VERDICTS | {"UNVERIFIED", "MISMATCH", "ERROR"}
OFFICIAL_QUERY_IDS = frozenset(f"Q{n:02d}" for n in range(43))


def geomean(vals: list[float]) -> float:
    return math.exp(sum(math.log(max(v, 0.001)) for v in vals) / len(vals)) if vals else 0.0


def fmt_ratio(r: float) -> str:
    return f"**{r:.2f}x**" if r >= 1.0 else f"{r:.2f}x"


def parity_cell(data: dict, passed: int, total: int) -> str:
    # Only a verified full-suite report may show a bare pass count; subsets and runs without a
    # DuckDB comparison stay marked unverified even when every checked query passed.
    cell = f"{passed}/{total}"
    return cell if data["summary"]["parity"]["verified"] else f"Unverified ({cell})"


def render_table(data: dict) -> str:
    queries = data["queries"]
    lines: list[str] = []
    if "trajectdb_v4" in queries[0]:
        lines.append(
            "| QID | TDB V4 Cold (ms) | DDB Cold (ms) | Cold Ratio | TDB V4 Hot (ms) | DDB Hot (ms) | Hot Ratio | V3→V4 Hot | Parity |"
        )
        lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---|")
        t_c_vals, d_c_vals, t_h_vals, d_h_vals = [], [], [], []
        passed = 0
        v3_hot: list[float] = []
        for q in queries:
            tdb = q["trajectdb_v4"]
            ddb = q.get("duckdb_2_0_1_same_vm") or q["duckdb_2_0_1"]
            v3 = q.get("trajectdb_v3_baseline") or q.get("trajectdb_v3") or {}
            tc = tdb["cold_ms"]
            dc = ddb["cold_ms"]
            th = tdb["hot_min_ms"]
            dh = ddb["hot_min_ms"]
            v3h = v3.get("hot_min_ms")
            cr = dc / tc
            hr = dh / th
            if v3h is not None:
                v3_hot.append(v3h)
            v3_cell = fmt_ratio(v3h / th) if v3h is not None else "—"
            parity = q.get("parity") or "UNVERIFIED"
            if parity in ("EXACT", "TIE_BREAK_MATCH", "UNORDERED_LIMIT_MATCH"):
                passed += 1
            t_c_vals.append(tc)
            d_c_vals.append(dc)
            t_h_vals.append(th)
            d_h_vals.append(dh)
            lines.append(
                f"| {q['id']} | {tc:.2f} | {dc:.2f} | {fmt_ratio(cr)} | {th:.2f} | {dh:.2f} | {fmt_ratio(hr)} | {v3_cell} | {parity} |"
            )
        tc_sum, dc_sum = sum(t_c_vals), sum(d_c_vals)
        th_sum, dh_sum = sum(t_h_vals), sum(d_h_vals)
        tc_gm, dc_gm = geomean(t_c_vals), geomean(d_c_vals)
        th_gm, dh_gm = geomean(t_h_vals), geomean(d_h_vals)
        parity_sum = parity_cell(data, passed, len(queries))
        # V3 aggregates need a V3 timing for every query; otherwise they compare different sets.
        complete_v3 = len(v3_hot) == len(queries)
        v3_sum = fmt_ratio(sum(v3_hot) / th_sum) if complete_v3 else "—"
        v3_gm = fmt_ratio(geomean(v3_hot) / th_gm) if complete_v3 else "—"
        lines.append(
            f"| **SUM** | **{tc_sum:.2f}** | {dc_sum:.2f} | {fmt_ratio(dc_sum / tc_sum)} | **{th_sum:.2f}** | {dh_sum:.2f} | {fmt_ratio(dh_sum / th_sum)} | {v3_sum} | {parity_sum} |"
        )
        lines.append(
            f"| **GEOMEAN** | **{tc_gm:.2f}** | {dc_gm:.2f} | {fmt_ratio(dc_gm / tc_gm)} | **{th_gm:.2f}** | {dh_gm:.2f} | {fmt_ratio(dh_gm / th_gm)} | {v3_gm} | — |"
        )
    elif "duckdb_2_0_1_same_vm" in queries[0]:
        lines.append(
            "| QID | TDB Cold (ms) | DDB Cold (ms) | Cold Ratio | TDB Hot (ms) | DDB Hot (ms) | Hot Ratio | Rows | Parity |"
        )
        lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---|")
        t_c_vals, d_c_vals, t_h_vals, d_h_vals = [], [], [], []
        passed = 0
        for q in queries:
            ddb = q["duckdb_2_0_1_same_vm"]
            tc = q["cold_ms"]
            dc = ddb["cold_ms"]
            th = q["hot_min_ms"]
            dh = ddb["hot_min_ms"]
            cr = dc / tc
            hr = dh / th
            parity = q.get("parity") or "UNVERIFIED"
            if parity in ("EXACT", "TIE_BREAK_MATCH", "UNORDERED_LIMIT_MATCH"):
                passed += 1
            t_c_vals.append(tc)
            d_c_vals.append(dc)
            t_h_vals.append(th)
            d_h_vals.append(dh)
            lines.append(
                f"| {q['id']} | {tc:.2f} | {dc:.2f} | {fmt_ratio(cr)} | {th:.2f} | {dh:.2f} | {fmt_ratio(hr)} | {q.get('row_count', 0)} | {parity} |"
            )
        tc_sum, dc_sum = sum(t_c_vals), sum(d_c_vals)
        th_sum, dh_sum = sum(t_h_vals), sum(d_h_vals)
        tc_gm, dc_gm = geomean(t_c_vals), geomean(d_c_vals)
        th_gm, dh_gm = geomean(t_h_vals), geomean(d_h_vals)
        parity_sum = parity_cell(data, passed, len(queries))
        lines.append(
            f"| **SUM** | **{tc_sum:.2f}** | {dc_sum:.2f} | {fmt_ratio(dc_sum / tc_sum)} | **{th_sum:.2f}** | {dh_sum:.2f} | {fmt_ratio(dh_sum / th_sum)} | — | {parity_sum} |"
        )
        lines.append(
            f"| **GEOMEAN** | **{tc_gm:.2f}** | {dc_gm:.2f} | {fmt_ratio(dc_gm / tc_gm)} | **{th_gm:.2f}** | {dh_gm:.2f} | {fmt_ratio(dh_gm / th_gm)} | — | — |"
        )
    else:
        lines.append("| QID | Cold (ms) | Hot Min (ms) | Rows | Status | Parity |")
        lines.append("|---|---:|---:|---:|---|---|")
        c_vals, h_vals = [], []
        for q in queries:
            c = q.get("cold_ms")
            h = q.get("hot_min_ms")
            if c is not None:
                c_vals.append(c)
            if h is not None:
                h_vals.append(h)
            c_s = f"{c:.2f}" if c is not None else "-"
            h_s = f"{h:.2f}" if h is not None else "-"
            lines.append(
                f"| {q['id']} | {c_s} | {h_s} | {q.get('row_count', 0)} | {q.get('status', 'OK')} | {q.get('parity', 'UNVERIFIED')} |"
            )
        p = data.get("summary", {}).get("parity", {})
        lines.append(
            f"| **SUM** | **{sum(c_vals):.2f}** | **{sum(h_vals):.2f}** | — | — | passed={p.get('passed', 0)}/{p.get('total', len(queries))} verified={p.get('verified', False)} |"
        )
    return "\n".join(lines) + "\n"


def check_parity_integrity(data: dict, scorecard_path: Path | None) -> None:
    queries = data["queries"]
    present = [q["id"] for q in queries]
    if not present or len(set(present)) != len(present) or not set(present) <= OFFICIAL_QUERY_IDS:
        raise SystemExit("ERROR: query identifiers must be distinct members of Q00-Q42")
    counts = dict.fromkeys(sorted(ALL_VERDICTS), 0)
    for q in queries:
        verdict = q.get("parity")
        if verdict not in counts:
            raise SystemExit(f"ERROR: {q['id']} has invalid parity {verdict!r}")
        counts[verdict] += 1
    summary = data["summary"]["parity"]
    if summary["breakdown"] != counts or summary["total"] != len(queries):
        raise SystemExit(f"ERROR: parity breakdown differs from the observed verdicts {counts}")
    passed = sum(counts[key] for key in ACCEPTED_VERDICTS)
    failed = counts["MISMATCH"] + counts["ERROR"]
    # Only a full 43-query run with every verdict accepted may claim verified parity.
    if (summary["passed"] != passed or summary.get("failed", 0) != failed
            or summary["unverified"] != counts["UNVERIFIED"]
            or summary["verified"] is not (passed == len(OFFICIAL_QUERY_IDS))):
        raise SystemExit("ERROR: parity summary contradicts per-query verdicts")
    if scorecard_path is None:
        return
    if not scorecard_path.is_file():
        raise SystemExit(f"ERROR: missing scorecard {scorecard_path}")
    text = scorecard_path.read_text()
    if "| None |" in text or "parity: null" in text:
        raise SystemExit(f"ERROR: {scorecard_path} still contains stale None / parity: null")
    # The whole table must match: header, every query row, SUM and GEOMEAN, and nothing more.
    lines = text.splitlines()
    expected = render_table(data).splitlines()
    if lines.count(expected[0]) != 1:
        raise SystemExit(f"ERROR: expected one matching table in {scorecard_path}")
    start = lines.index(expected[0])
    end = start
    while end < len(lines) and lines[end].startswith("|"):
        end += 1
    if end - start != len(expected):
        raise SystemExit(f"ERROR: row count differs from {scorecard_path}")
    for position, (actual, wanted) in enumerate(zip(lines[start:end], expected), start + 1):
        if actual != wanted:
            raise SystemExit(f"ERROR: {scorecard_path}:{position} differs from JSON. Expected {wanted}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Verify or render ClickBench 100M scorecard tables from JSON.")
    ap.add_argument("--json", type=Path, default=Path("benchmarks/clickbench/gcp_100m_c4a_standard_16.json"))
    ap.add_argument("--scorecard", type=Path, default=Path("benchmarks/clickbench/SCORECARD_100M_GCP.md"))
    ap.add_argument("--check", action="store_true",
                    help="Verify the parity summary and that the scorecard holds the entire rendered table.")
    args = ap.parse_args()
    data = json.loads(args.json.read_text())
    check_parity_integrity(data, args.scorecard if args.check else None)
    if args.check:
        print(f"OK: {args.json} ({len(data['queries'])} queries) matches the entire table in {args.scorecard}.")
        return 0
    sys.stdout.write(render_table(data))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
