"""Tests for scripts/gen_tpch_tables.py (standard library only).

Run from the repository root:

    python3 -I scripts/test_gen_tpch_tables.py -v
"""
import importlib.util
import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_SPEC = importlib.util.spec_from_file_location("gen_tpch_tables", Path(__file__).with_name("gen_tpch_tables.py"))
gen = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(gen)


def _query(qid, rows, t_hot, d_hot, t_cold, d_cold, parity="PASS", **extra):
    q = {
        "id": qid,
        "row_count": rows,
        "trajectdb": {"hot_min_ms": t_hot, "cold_ms": t_cold, "parity": parity},
        "duckdb_2_0_1": {"hot_min_ms": d_hot, "cold_ms": d_cold},
    }
    q.update(extra)
    return q


FIXTURE = {
    "scale_factor": 10.0,
    "queries": [
        _query("Q01", 4, 10.0, 20.0, 100.0, 150.0),
        _query("Q07", 4, 30.0, 27.0, 90.0, 120.0),
        _query("Q11", 0, 5.0, 4.0, 50.0, 80.0, q11_fraction=0.0001),
    ],
}


class TablesFromFixture(unittest.TestCase):
    def test_rows_equal_the_json(self):
        lines = gen.build_tables(FIXTURE).splitlines()
        self.assertEqual(
            lines[2],
            "| Q01 | 4 | PASS | 10.00 | 20.00 | 2.000x | not tested | 100.00 | 150.00 | 1.500x | not tested |",
        )
        self.assertEqual(
            lines[3],
            "| Q07 | 4 | PASS | 30.00 | 27.00 | 0.900x | not tested | 90.00 | 120.00 | 1.333x | not tested |",
        )
        self.assertEqual(
            lines[4],
            "| Q11 | 0 | PASS | 5.00 | 4.00 | 0.800x | invalid | 50.00 | 80.00 | 1.600x | invalid |",
        )

    def test_summary_leaves_invalid_q11_out_and_says_untested(self):
        text = gen.build_tables(FIXTURE)
        self.assertIn(
            "TrajectDB was faster on 1 of 2 valid queries by hot-min and on 2 of 2 by cold time",
            text,
        )
        self.assertIn("not significance-tested", text)
        self.assertIn(
            "Valid queries only: hot-min sum 0.040 s TrajectDB vs 0.047 s DuckDB "
            "(geometric mean 17.32 ms vs 23.24 ms); cold sum 0.19 s vs 0.27 s.",
            text,
        )
        self.assertIn("Invalid and left out of the counts and sums: Q11: Q11 FRACTION 0.0001", text)

    def test_parity_failure_is_invalid(self):
        report = {"queries": [_query("Q03", 10, 1.0, 2.0, 3.0, 4.0, parity="FAIL")]}
        text = gen.build_tables(report)
        self.assertIn("| Q03 | 10 | FAIL | 1.00 | 2.00 | 2.000x | invalid |", text)
        self.assertIn("faster on 0 of 0 valid queries", text)

    def test_verdicts_are_shown_and_counted(self):
        report = json.loads(json.dumps(FIXTURE))
        report["queries"][0]["verdict"] = {"hot": {"verdict": "win"}, "cold": {"verdict": "tie"}}
        report["queries"][1]["verdict"] = {"hot": {"verdict": "loss"}, "cold": {"verdict": "win"}}
        report["queries"][2]["verdict"] = {"hot": {"verdict": "invalid"}, "cold": {"verdict": "invalid"}}
        text = gen.build_tables(report)
        self.assertIn("| Q01 | 4 | PASS | 10.00 | 20.00 | 2.000x | win | 100.00 | 150.00 | 1.500x | tie |", text)
        self.assertIn(
            "Hot, 2 valid queries: 1 significant wins, 0 ties, 1 significant losses, 0 unstable", text
        )
        self.assertIn(
            "Cold, 2 valid queries: 1 significant wins, 1 ties, 0 significant losses, 0 unstable", text
        )
        self.assertNotIn("not significance-tested", text)

    def test_manual_invalid_spec(self):
        self.assertEqual(gen.parse_invalid(["Q11:ran at the SF1 fraction"]), {"Q11": "ran at the SF1 fraction"})
        with self.assertRaises(ValueError):
            gen.parse_invalid(["Q11"])
        with self.assertRaises(ValueError):
            gen.parse_invalid(["Q11:"])


class TablesFromCommittedArtifacts(unittest.TestCase):
    """The generator reproduces the counts the committed TPC-H artifacts support."""

    def _load(self, name):
        return json.loads((ROOT / "benchmarks" / "tpch" / name).read_text(encoding="utf-8"))

    def test_n2d_rows_match_json_and_counts(self):
        report = self._load("gcp_sf10_n2d_standard_32.json")
        text = gen.build_tables(report)
        for q in report["queries"]:
            t, d = q["trajectdb"], q["duckdb_2_0_1"]
            row = next(l for l in text.splitlines() if l.startswith(f"| {q['id']} |"))
            self.assertIn(f"| {t['hot_min_ms']:.2f} | {d['hot_min_ms']:.2f} |", row)
            self.assertIn(f"| {t['cold_ms']:.2f} | {d['cold_ms']:.2f} |", row)
        # All 22 queries are valid there (Q11 used FRACTION 0.0001/SF and returned 8,685 rows).
        self.assertIn(
            "TrajectDB was faster on 20 of 22 valid queries by hot-min and on 21 of 22 by cold time",
            text,
        )
        self.assertNotIn("Invalid and left out", text)

    def test_c4a_counts_leave_out_q11(self):
        report = self._load("gcp_sf10_c4a_standard_16.json")
        text = gen.build_tables(
            report,
            trajectdb_key="trajectdb_copart_p64",
            manual_invalid={"Q11": "ran with FRACTION 0.0001 at SF10 and returned 0 rows"},
        )
        self.assertIn(
            "TrajectDB was faster on 20 of 21 valid queries by hot-min and on 19 of 21 by cold time",
            text,
        )
        self.assertIn("| Q11 | 0 | PASS |", text)
        self.assertIn("Invalid and left out of the counts and sums: Q11:", text)


# The pages that publish the c4a-standard-16 per-query table (from the 15 December 2026
# documented-protocol repeat 1 artifact), and whether the table also has the MaxRelErr column.
C4A_PAGES = (
    ("benchmarks/tpch/SCORECARD_SF10_GCP.md", True),
    ("docs/benchmarks/grand-slam-scorecards.md", False),
)
C4A_CURRENT_ARTIFACT = "benchmarks/tpch/runs/2026-12-15-c4a/documented-protocol/parity_rep1.json"
# A figure shown with two decimals equals the artifact's value rounded either way at the half.
TWO_DECIMALS = 0.005 + 1e-9


class CommittedC4aTables(unittest.TestCase):
    """The hand-written c4a tables on the scorecard pages equal the Dec 15 SF10 JSON."""

    @staticmethod
    def rows(rel):
        """Cells (bold markers removed) of the Q01-Q22, SUM and GEOMEAN rows of the table on `rel`."""
        out = {}
        for line in (ROOT / rel).read_text(encoding="utf-8").splitlines():
            if not line.startswith("|"):
                continue
            cells = [c.strip().strip("*").strip() for c in line.strip().strip("|").split("|")]
            if re.fullmatch(r"Q\d\d|SUM|GEOMEAN", cells[0]):
                out[cells[0]] = cells
        return out

    def assert_ms(self, cell, value):
        self.assertLessEqual(abs(float(cell.replace(",", "")) - value), TWO_DECIMALS, (cell, value))

    def test_per_query_rows_equal_the_json(self):
        report = json.loads((ROOT / C4A_CURRENT_ARTIFACT).read_text(encoding="utf-8"))
        self.assertEqual(report["q11_fraction"], 1e-05)
        by_id = {q["id"]: q for q in report["queries"]}
        self.assertEqual(by_id["Q11"]["row_count"], 8685)
        for rel, has_rel_err in C4A_PAGES:
            rows = self.rows(rel)
            self.assertEqual(sorted(k for k in rows if k.startswith("Q")), sorted(by_id), rel)
            for qid, q in by_id.items():
                cells = rows[qid]
                duck, tdb = q["duckdb_2_0_1"], q["trajectdb"]
                with self.subTest(page=rel, query=qid):
                    self.assertEqual(int(cells[1]), q["row_count"])
                    self.assert_ms(cells[2], duck["cold_ms"])
                    self.assert_ms(cells[3], tdb["cold_ms"])
                    self.assert_ms(cells[5], duck["hot_min_ms"])
                    self.assert_ms(cells[6], tdb["hot_min_ms"])
                    # Ratios are DuckDB time / TrajectDB time.
                    for cell, d, t in ((cells[4], duck["cold_ms"], tdb["cold_ms"]),
                                       (cells[7], duck["hot_min_ms"], tdb["hot_min_ms"])):
                        self.assertTrue(cell.endswith("x"), cell)
                        self.assertLessEqual(abs(float(cell[:-1]) - d / t), TWO_DECIMALS, (cell, d / t))
                    if has_rel_err:
                        self.assertEqual(cells[8], f"{tdb['max_rel_err']:.2e}")

    def test_sum_and_geomean_rows_equal_the_json_and_qualify_the_win_count(self):
        summary = json.loads((ROOT / C4A_CURRENT_ARTIFACT).read_text(encoding="utf-8"))["summary"]
        duck, tdb = summary["duckdb_2_0_1_same_vm"], summary["trajectdb"]
        for rel, _ in C4A_PAGES:
            rows = self.rows(rel)
            for label, cold, hot in (("SUM", "cold_sum_ms", "hot_min_sum_ms"),
                                     ("GEOMEAN", "cold_geomean_ms", "hot_min_geomean_ms")):
                cells = rows[label]
                with self.subTest(page=rel, row=label):
                    self.assert_ms(cells[2], duck[cold])
                    self.assert_ms(cells[3], tdb[cold])
                    self.assert_ms(cells[5], duck[hot])
                    self.assert_ms(cells[6], tdb[hot])
            for cell in (rows["SUM"][4], rows["SUM"][7]):
                with self.subTest(page=rel, cell=cell):
                    self.assertIn("21/22", cell)


if __name__ == "__main__":
    unittest.main()
