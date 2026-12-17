#!/usr/bin/env python3
"""Check SearchBench 1M cold results against the committed independent oracle.

Input is JSONL with one {"id":"Q01","rows":[[101481]]} record per query.
Run python3 compare_cold.py results.jsonl [--oracle path/to/oracle_1m.json].
Print a body-free JSON report. Exit 0 for agreement on all available checks,
1 for differences, 2 for incomplete, malformed or duplicate records.

Q56, Q60, Q65 have no ordering. Compare complete group tuples as multisets
and check any requested ordering separately, allowing ties in the sort key.
The BM25 oracle breaks ties by source row ID, which the SQL does not select.
Compare top-five (timestamp_ns, service) signatures as multisets within each
consecutive equal-score block at the oracle's six decimal places. Preserve
duplicates. A different sampled member of a tie crossing rank five is reported
as a sample discrepancy, not proof of a ranking bug. DuckDB stores recent
timestamps to microseconds, so compare service multisets within each such
time bucket, but check the actual timestamp order at full precision.
"""
import argparse
import hashlib
import json
import re
import sys
from collections import Counter
from datetime import datetime, timezone
from itertools import groupby
from pathlib import Path

IDS = {f"Q{i:02}" for i in range(1, 93)}
UNORDERED = {"Q56", "Q60", "Q65"}
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate JSON key")
    return obj


def read_rows(raw):
    results = {}
    for line in raw.splitlines():
        obj = json.loads(line, object_pairs_hook=unique)
        qid, rows = obj["id"], obj["rows"]
        if qid not in IDS or qid in results or not isinstance(rows, list):
            raise ValueError("bad query record")
        results[qid] = rows
    if set(results) != IDS:
        raise ValueError("incomplete query set")
    return results


def epoch_ns(value):
    if type(value) is int:
        return value
    if isinstance(value, str) and value.isdigit():
        return int(value)
    # Interpret timestamps without an offset as UTC. Avoid floating-point epochs.
    m = re.fullmatch(r"(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(?:Z|\+00:00)?", value)
    if not m:
        raise ValueError("invalid timestamp")
    delta = datetime.fromisoformat(m[1]).replace(tzinfo=timezone.utc) - EPOCH
    return (delta.days * 86400 + delta.seconds) * 10**9 + int((m[2] or "").ljust(9, "0"))


def sampled_matches(observed, expected, sort_keys):
    """Match the exact sample, ignoring permutations inside tied blocks."""
    if len(expected) != 5 or len(sort_keys) != 5 or len(observed) < 5:
        return False
    for _, indices in groupby(range(len(expected)), key=sort_keys.__getitem__):
        block = list(indices)
        if Counter(observed[i] for i in block) != Counter(expected[i] for i in block):
            return False
    return True


def compare(qid, rows, ref):
    task = ref["task"]
    width = {"count": 1, "join": 1, "top_k": 3, "recent": 4, "group_by": 3 if qid == "Q67" else 2}[task]
    checks = {"row_count": len(rows) == ref["rows"],
              "column_count": all(isinstance(r, list) and len(r) == width for r in rows)}
    if not all(checks.values()):
        return checks
    if task in ("count", "join"):
        checks["scalar"] = type(rows[0][0]) is int and rows[0][0] == ref["count"]
    elif task == "group_by":
        minute = "Q61" <= qid <= "Q65"

        def canonical(keys, count):
            if type(count) is not int:
                raise ValueError("invalid group count")
            return (epoch_ns(keys[0]), count) if minute else (*keys, count)

        got = [canonical(r[:-1], r[-1]) for r in rows]
        want = [canonical(r["keys"], r["count"]) for r in ref["ordered_rows"]]
        checks["all_group_keys_and_counts"] = Counter(got) == Counter(want)
        if qid not in UNORDERED:
            keys = [r[0] if minute else -r[-1] for r in got]
            checks["group_order"] = keys == sorted(keys)
    elif task == "top_k":
        sample = ref["top5"]
        observed = [(epoch_ns(r[0]), r[1]) for r in rows[:5]]
        expected = [(s["timestamp_ns"], s["service"]) for s in sample]
        checks["bm25_top5_time_service"] = sampled_matches(
            observed, expected, [s["bm25"] for s in sample])
    elif "top5_timestamps" in ref:
        times = [epoch_ns(r[0]) for r in rows]
        checks["recent_descending_ns"] = times == sorted(times, reverse=True)
        stamps = [epoch_ns(t) // 1000 for t in ref["top5_timestamps"]]
        observed = [(times[i] // 1000, r[1]) for i, r in enumerate(rows[:5])]
        expected = list(zip(stamps, ref["top5_services"]))
        checks["recent_top5_time_service_us"] = sampled_matches(observed, expected, stamps)
        checks["recent_last_time_us"] = times[-1] // 1000 == epoch_ns(ref["last_timestamp"]) // 1000
    return checks


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("results", type=Path)
    parser.add_argument("--oracle", type=Path)
    args = parser.parse_args()
    script = Path(__file__).resolve()
    path = args.oracle or script.with_name("oracle_1m.json")
    raw = args.results.read_bytes()
    oracle_bytes = path.read_bytes()
    oracle = json.loads(oracle_bytes, object_pairs_hook=unique)
    if oracle["dataset"] != "otel_logs_1m" or oracle["row_count"] != 1_000_000 or set(oracle["queries"]) != IDS:
        raise ValueError("unexpected oracle")
    results = read_rows(raw)
    totals, passed, coverage, discrepancies = Counter(), Counter(), Counter(), {}
    for qid in sorted(IDS):
        ref = oracle["queries"][qid]
        checks = compare(qid, results[qid], ref)
        totals.update(checks.keys())
        passed.update(k for k, ok in checks.items() if ok)
        failed = [k for k, ok in checks.items() if not ok]
        if failed:
            discrepancies[qid] = failed
        level = ("complete" if ref["task"] in ("count", "join", "group_by")
                 else "shape_only" if "Q76" <= qid <= "Q83" else "sampled")
        coverage[level] += 1
    print(json.dumps({
        "oracle_sha256": hashlib.sha256(oracle_bytes).hexdigest(),
        "results_sha256": hashlib.sha256(raw).hexdigest(),
        "oracle_sources": Counter(q["source"] for q in oracle["queries"].values()),
        "coverage_by_query": coverage,
        "checks": {k: {"matched": passed[k], "checked": n} for k, n in totals.items()},
        "discrepancies": discrepancies,
        "limits": [
            "Q33-Q53 have five timestamp/service signatures. Scores and source row IDs are not projected.",
            "Q68-Q75 have five timestamp/service signatures and a last timestamp at microsecond precision.",
            "Q76-Q83 have row counts only. No recent or BM25 result has a full row oracle."
        ]
    }, indent=2))
    return int(bool(discrepancies))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, TypeError, KeyError, IndexError, AttributeError, OSError, OverflowError):
        print("Invalid or unreadable input. Expected the 1M oracle and one JSONL record per Q01-Q92.", file=sys.stderr)
        sys.exit(2)
