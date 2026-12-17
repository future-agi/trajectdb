#!/usr/bin/env python3
"""Recompute independent checks for all 92 SearchBench queries on the 1M public fixture.

Use alongside compare_cold.py, which compares with the saved oracle. Recompute
the 70 DuckDB queries here, plus the Python proximity and BM25 references.
Needs DuckDB and PyArrow in an existing environment. E.g.
python -B benchmarks/searchbench/compare_fixture.py rows.jsonl

Q33-Q53 are scored over the full corpus using the reference tokenizer, distance
and phrase-occurrence helpers. Each returned tuple must exist with sufficient
multiplicity, match its predicate and have the independently computed score for
its rank. Scores are compared to six decimals per the committed Python oracle.
The rank check permits ties, including at rank 100. A separate sample check
retains the top five reference projections, allowing permutations within ties.
Q68-Q83 use upstream DuckDB predicates without LIMIT. Ordered queries must have
the 100 latest timestamps including nanoseconds. Unordered queries accept any
100 qualifying rows. In both cases complete tuples and multiplicities must
match the eligible source rows. No source row values are emitted.
"""
import argparse
from collections import Counter, defaultdict
import hashlib
import heapq
import json
import math
from pathlib import Path
import re
import sys

import duckdb
import pyarrow.parquet as pq

if __package__:
    from . import generate_oracle_1m as helpers
    from .compare_cold import compare, epoch_ns, read_rows, sampled_matches
else:
    import generate_oracle_1m as helpers
    from compare_cold import compare, epoch_ns, read_rows, sampled_matches


def ranked(bodies, payment, source, results, ref, table):
    tokens = helpers.TOKEN_RE.findall
    df = Counter()
    proximity = 0
    length_sum = 0
    for body, n in bodies.items():
        terms = tokens(body.lower())
        length_sum += len(terms) * n
        if helpers.has_proximity_slop2(terms, "failed", "order"):
            proximity += n
        for term in set(terms):
            df[term] += n
    size = sum(bodies.values())
    if size != 1_000_000:
        raise ValueError("unexpected fixture size")
    mean = length_sum / size
    terms = {
        33: "charge", 34: "connection", 35: "payment", 36: "failed order",
        37: "failed charge card cache", 38: "failed send order confirmation email service expected post",
        39: "error failed", 40: "connection request conversion post",
        41: "payment exception refused send confirmation email expected deadline",
        42: "error failed charge cache", 52: "error", 53: "charge",
    }
    terms = {q: items.split() for q, items in terms.items()}
    terms[46] = sorted(t for t in df if t.startswith("conn"))
    terms[47] = sorted(t for t in df if t.startswith("charg"))
    terms[50] = terms[46]
    for limit in (1, 2):
        terms[47 + limit] = sorted(t for t in df if abs(len(t) - 10) <= limit
                                   and helpers.damerau_levenshtein(t, "connection") <= limit)
    phrases = {43: "place order", 44: "failed to place order",
               45: "post to email service expected 200 got 500"}
    phrases = {q: value.split() for q, value in phrases.items()}
    idf = {term: math.log1p((size - n + 0.5) / (n + 0.5)) for term, n in df.items()}

    # Each distinct body is tokenized once per pass. Its multiplicity contributes to every rank.
    histograms = defaultdict(Counter)
    observed = {q: [(epoch_ns(t), s, b) for t, s, b in results[f"Q{q}"]] for q in range(33, 54)}
    scored = {q: {b: None for _, _, b in rows} for q, rows in observed.items()}
    for body, n in bodies.items():
        seq = tokens(body.lower())
        tf = Counter(seq)
        penalty = 1.2 * (0.25 + 0.75 * len(seq) / mean)

        def weight(freq):
            return 2.2 * freq / (freq + penalty)

        scores = {}
        for q, wanted in terms.items():
            if q in (36, 37, 38) and not all(t in tf for t in wanted):
                continue
            if q == 42 and sum(t in tf for t in wanted) < 2:
                continue
            if q == 52 and "cache" in tf:
                continue
            scores[q] = sum(idf[t] * weight(tf[t]) for t in wanted if t in tf)
        for q, phrase in phrases.items():
            freq = helpers.count_phrase_occurrences(seq, phrase)
            if freq:
                scores[q] = sum(idf[t] for t in phrase) * weight(freq)
        scores[51] = scores.get(44, 0) + scores[33]
        for q, score in scores.items():
            hits = payment.get(body, 0) if q == 53 else n
            if score > 0 and hits:
                score = round(score, 6)
                histograms[q][score] += hits
                if body in scored[q]:
                    scored[q][body] = score

    reports = {"Q13": {"proximity": results["Q13"] == [[proximity]]}}
    for q, actual in observed.items():
        qid = f"Q{q}"
        counts = histograms[q]
        expected = heapq.nlargest(100, counts.elements())
        oracle = ref[qid]
        # SQL does not project a source ID. Check the projected tuple from
        # each committed top-five source ID, preserving tied multiplicity.
        sample = oracle["top5"]
        expected_rows = [
            tuple(table[col][item["row_id"]].as_py() for col in ("original_ns", "ServiceName", "Body"))
            for item in sample
        ]
        reports[qid] = {
            "top5_source_row_projections": len(actual) >= 5 and sampled_matches(
                actual, expected_rows, [item["bm25"] for item in sample]),
            "corpus_hit_count": sum(counts.values()) == oracle["total_matching_docs"],
            "oracle_top5_scores": expected[:5] == [r["bm25"] for r in oracle["top5"]],
            "oracle_kth_score": (expected[-1] if expected else 0.0) == oracle["kth_score"],
            "tuples_and_multiplicity": not (Counter(actual) - source),
            "all_returned_ranks": [scored[q][b] for _, _, b in actual] == expected,
        }
        if q == 53:
            reports[qid]["payment_and_window"] = all(s == "payment" and START <= t <= END for t, s, _ in actual)
    return reports


START = 1_758_585_600_000_000_000
END = START + 6 * 3600 * 10**9


def duckdb_reference(table, results, base):
    reports = {}
    queries = helpers.parse_queries_sql(base / "upstream/duckdb-parquet/queries.sql")
    with duckdb.connect(":memory:", config={"threads": 2}) as db:
        db.execute("SET TimeZone='UTC'")
        db.register("otel_logs", table)
        db.execute((base / "upstream/duckdb-parquet/macros.sql").read_text())
        for qid, (_, sql) in sorted(queries.items()):
            if sql.upper().startswith("UNSUPPORTED"):
                continue
            num = int(qid[1:])
            if not 68 <= num <= 83:
                rows = db.execute(sql).fetchall()
                if 54 <= num <= 67:
                    groups = [{"keys": [helpers.fmt_ts_value(v) for v in r[:-1]],
                               "count": r[-1]} for r in rows]
                    fresh = {"rows": len(rows), "task": "group_by", "ordered_rows": groups}
                else:
                    fresh = {"rows": 1, "task": "count", "count": rows[0][0]}
                reports[qid] = compare(qid, results[qid], fresh)
                continue
            # The independent fixture retains integer ns, unlike DuckDB TIMESTAMPTZ.
            sql = re.sub(r"( ORDER BY Timestamp DESC)? LIMIT 100;$", "", sql)
            if "LIMIT" in sql:
                raise ValueError("unexpected SQL")
            sql = sql.replace("SELECT Timestamp,", "SELECT original_ns,")
            eligible = db.execute(sql).fetchall()
            actual = [(epoch_ns(t), s, level, b) for t, s, level, b in results[qid]]
            reports[qid] = {
                "complete_eligible_tuples": not (Counter(actual) - Counter(eligible)),
                "limit": len(actual) == min(100, len(eligible)),
            }
            if num <= 75:
                reports[qid]["all_latest_ns"] = [row[0] for row in actual] == heapq.nlargest(
                    100, (row[0] for row in eligible))
    return reports


def check_fixture(results, fixture, ref):
    """Return per-query checks for one complete capture, outside any latency timer."""
    base = Path(__file__).resolve().parent
    columns = ["Timestamp", "ServiceName", "Body", "SeverityText", "SeverityNumber", "ScopeName", "TraceId"]
    table = pq.read_table(fixture, columns=columns)
    table = table.append_column("original_ns", table["Timestamp"].cast("int64"))
    reports = duckdb_reference(table, results, base)

    wanted = {(epoch_ns(t), s, b) for q in range(33, 54) for t, s, b in results[f"Q{q}"]}
    source, payment, bodies = Counter(), Counter(), Counter()
    for batch in table.select(["original_ns", "ServiceName", "Body"]).to_batches(max_chunksize=65536):
        for t, s, body in zip(*(col.to_pylist() for col in batch.columns)):
            bodies[body] += 1
            if (t, s, body) in wanted:
                source[t, s, body] += 1
            if s == "payment" and START <= t <= END:
                payment[body] += 1
    reports.update(ranked(bodies, payment, source, results, ref, table))
    if set(reports) != set(results):
        raise ValueError("incomplete fixture coverage")
    return reports


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("results", type=Path)
    base = Path(__file__).resolve().parent
    parser.add_argument("--parquet", type=Path, default=base / "data/otel_logs_1m/part_000.parquet")
    parser.add_argument("--oracle", type=Path, default=base / "oracle_1m.json")
    args = parser.parse_args()
    raw = args.results.read_bytes()
    results = read_rows(raw)
    ref = json.loads(args.oracle.read_bytes())["queries"]
    fixture = args.parquet
    reports = check_fixture(results, fixture, ref)
    checks, passed, failed = Counter(), Counter(), {}
    for qid, values in sorted(reports.items()):
        checks.update(values.keys())
        passed.update(k for k, ok in values.items() if ok)
        if not all(values.values()):
            failed[qid] = [k for k, ok in values.items() if not ok]
    print(json.dumps({
        "fixture_sha256": hashlib.sha256(fixture.read_bytes()).hexdigest(),
        "results_sha256": hashlib.sha256(raw).hexdigest(),
        "fixture_rows": pq.read_metadata(fixture).num_rows,
        "queries_checked": len(reports),
        "queries_matched": len(reports) - len(failed),
        "duckdb_version": duckdb.__version__,
        "checks": {k: {"matched": passed[k], "checked": n} for k, n in checks.items()},
        "discrepancies": failed,
        "scope": (
            "41 scalar results, 14 grouped results, 21 BM25 top-100 rankings by independently "
            "recomputed scores (6 decimals), 8 ordered and 8 unordered recent queries. "
            "Includes source tuple multiplicity. Does not compare unprojected engine scores."
        )
    }, indent=2))
    return int(bool(failed))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:
        print(f"Cannot complete fixture validation ({type(error).__name__}).", file=sys.stderr)
        sys.exit(2)
