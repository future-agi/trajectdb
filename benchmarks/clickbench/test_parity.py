#!/usr/bin/env python3
"""Checks for the ClickBench scorecard generator and the comparator in examples/clickbench_100m.rs.

ArchivedScorecard needs only the standard library. It checks that SCORECARD_100M_GCP.md holds the
table rendered from gcp_100m_c4a_standard_16.json, that the check rejects a changed timing, a
contradicting parity summary and a repeated query identifier, that a subset report cannot
claim verified parity, and that the scorecard notes the literal-keyed build behind its Q28 row
(TRA-98). CI runs it through tests/e2e_clickbench_scorecard.rs:

    python3 benchmarks/clickbench/test_parity.py -v ArchivedScorecard

ClickBenchParity writes two tiny synthetic Parquet parts and runs the example against them with
--verify-duckdb-parquet. It exercises comparator paths, never performance. It needs Python DuckDB
and a built example, and fails rather than skips when either is missing:

    cargo build --locked --example clickbench_100m
    uv run --no-project --with duckdb==2.0.1 python3 benchmarks/clickbench/test_parity.py -v

Set CLICKBENCH_100M_BINARY to test another build of the example.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))

from generate_scorecard import check_parity_integrity, render_table  # noqa: E402

BINARY = Path(
    os.environ.get("CLICKBENCH_100M_BINARY")
    or ROOT / os.environ.get("CARGO_TARGET_DIR", "target") / "debug" / "examples" / "clickbench_100m"
)
ARCHIVE = HERE / "gcp_100m_c4a_standard_16.json"
SCORECARD = HERE / "SCORECARD_100M_GCP.md"


class ArchivedScorecard(unittest.TestCase):
    def test_archived_timing_and_report_drift(self):
        data = json.loads(ARCHIVE.read_text())
        check_parity_integrity(data, SCORECARD)
        data["queries"][0]["trajectdb_v4"]["cold_ms"] += 1
        with self.assertRaisesRegex(SystemExit, "differs from JSON"):
            check_parity_integrity(data, SCORECARD)
        data["summary"]["parity"]["passed"] += 1
        with self.assertRaisesRegex(SystemExit, "contradicts"):
            check_parity_integrity(data, None)
        data["queries"][1]["id"] = data["queries"][0]["id"]
        with self.assertRaisesRegex(SystemExit, "distinct"):
            check_parity_integrity(data, None)

    def test_subset_reports_stay_unverified(self):
        data = json.loads(ARCHIVE.read_text())
        data["queries"] = data["queries"][:1]
        data["queries"][0]["parity"] = "EXACT"
        parity = data["summary"]["parity"]
        parity.update(
            passed=1,
            unverified=0,
            total=1,
            verified=False,
            breakdown={**dict.fromkeys(parity["breakdown"], 0), "EXACT": 1},
        )
        check_parity_integrity(data, None)
        self.assertIn("| Unverified (1/1) |", render_table(data))
        parity["verified"] = True
        with self.assertRaisesRegex(SystemExit, "contradicts"):
            check_parity_integrity(data, None)

    def test_q28_literal_keyed_note(self):
        # TRA-98: the archived Q28 time comes from a build that keyed Q28's fast path on the exact
        # benchmark regex string. The note sits below the table, outside its '|' block, and the
        # prose that credits the Q28 speedup names that build.
        lines = SCORECARD.read_text().splitlines()
        geomean = next(i for i, line in enumerate(lines) if line.startswith("| **GEOMEAN** |"))
        notes = [i for i, line in enumerate(lines) if "**Q28 note:**" in line]
        self.assertEqual(len(notes), 1, "expected one Q28 note")
        note = lines[notes[0]]
        self.assertGreater(notes[0], geomean)
        self.assertFalse(note.startswith("|"))
        self.assertIn("exact match on the benchmark regex string", note)
        self.assertIn("is_url_domain_extract_pattern", note)
        credit = [line for line in lines if "slashing `Q28`" in line]
        self.assertEqual(len(credit), 1, "expected one line crediting the Q28 speedup")
        self.assertIn("literal-keyed", credit[0])


class ClickBenchParity(unittest.TestCase):
    """Two tiny synthetic Parquet parts exercise ClickBench comparator paths, never performance."""

    @classmethod
    def setUpClass(cls):
        try:
            import duckdb
        except ImportError as error:
            raise RuntimeError(
                "ClickBenchParity needs Python DuckDB: uv run --no-project --with duckdb==2.0.1 "
                "python3 benchmarks/clickbench/test_parity.py -v"
            ) from error
        if not BINARY.is_file():
            raise RuntimeError(f"missing {BINARY}: run cargo build --locked --example clickbench_100m")
        cls.duckdb = duckdb

    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.path = Path(work.name)
        for part in range(2):
            target = str(self.path / f"hits_{part}.parquet").replace("'", "''")
            self.duckdb.execute(f"""
                COPY (
                  SELECT 62 AS CounterID, 15900 AS EventDate, i AS UserID,
                    1373846400 + 60 * (i // 20) AS EventTime, i AS WatchID,
                    i % 4 AS SearchEngineID, 'phrase-' || i AS SearchPhrase,
                    'https://google.com/' || i AS URL, 'Google' AS Title,
                    1 AS AdvEngineID, 2 AS ResolutionWidth, 7 AS RegionID,
                    'T' AS MobilePhoneModel, 42 AS MobilePhone, 'https://example.org/a' AS Referer,
                    0 AS IsRefresh, 0 AS DontCountHits, 1 AS IsLink, 0 AS IsDownload,
                    -1 AS TraficSourceID, i AS ClientIP, i AS URLHash,
                    3594120000172545465 AS RefererHash, 800 AS WindowClientWidth, 600 AS WindowClientHeight
                  FROM range({part * 600}, {(part + 1) * 600}) t(i)
                ) TO '{target}' (FORMAT PARQUET)
            """)

    def run_queries(self, reference, subset, *, reload=True):
        report = self.path / ("first.json" if reload else "second.json")
        report.unlink(missing_ok=True)
        cmd = [str(BINARY), "--data-dir", str(self.path / "db"), "--tries", "2",
               "--verify-duckdb-parquet", str(reference), "--out-json", str(report)]
        if subset:
            cmd.extend(["--only-queries", subset])
        cmd.extend(["--parquet-dir", str(self.path)] if reload else ["--skip-load"])
        run = subprocess.run(cmd, capture_output=True, text=True, timeout=480)
        if not report.is_file():
            self.fail(f"{run.stdout}\n{run.stderr}")
        result = json.loads(report.read_text())
        check_parity_integrity(result, None)
        self.assertEqual(result["summary"]["parity"]["duckdb_version"], self.duckdb.__version__)
        self.assertEqual(result["completed"], run.returncode == 0)
        verdicts = {q["id"]: q["parity"] for q in result["queries"]}
        print(f"DuckDB {self.duckdb.__version__}, exit {run.returncode}, verdicts {verdicts}", flush=True)
        for q in result["queries"]:
            if q["parity"] in {"ERROR", "MISMATCH"}:
                print(q["id"], q.get("parity_detail"), flush=True)
        return run, result, verdicts

    def test_all_43_against_synthetic_parquet(self):
        run, result, verdicts = self.run_queries(self.path, None)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(len(verdicts), 43)
        self.assertTrue(result["summary"]["parity"]["verified"])
        self.assertEqual(result["summary"]["parity"]["comparison_scope"],
                         "all distinct trial results, float tolerance 1e-6 absolute or relative")
        self.assertEqual(result["total_rows"], 1200)
        table = self.path / "synthetic.md"
        table.write_text(render_table(result))
        check_parity_integrity(result, table)

    def test_real_pool_unordered_and_hidden_order(self):
        run, result, verdicts = self.run_queries(self.path, "0,6,14,16,17,23,24,38,40,42")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(len(verdicts), 10)
        self.assertFalse(result["summary"]["parity"]["verified"])
        # Either engine can choose any ten of the tied groups. Require a real
        # boundary-pool comparison without pinning a particular ordering.
        tied = [verdicts[k] for k in ("Q14", "Q16", "Q23", "Q38", "Q40")]
        self.assertIn("TIE_BREAK_MATCH", tied)
        self.assertTrue(all(v in {"EXACT", "TIE_BREAK_MATCH"} for v in tied))
        self.assertIn(verdicts["Q17"], {"EXACT", "UNORDERED_LIMIT_MATCH"})
        self.assertIn(verdicts["Q24"], {"EXACT", "TIE_BREAK_MATCH"})
        # Half of the data as the reference: the reloaded database must not pass.
        run, result, verdicts = self.run_queries(self.path / "hits_0.parquet", "0,14,17", reload=False)
        self.assertNotEqual(run.returncode, 0)
        self.assertEqual(verdicts["Q00"], "MISMATCH")
        self.assertFalse(result["summary"]["parity"]["verified"])


if __name__ == "__main__":
    unittest.main()
