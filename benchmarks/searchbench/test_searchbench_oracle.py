"""TRA-70 regression checks for the SearchBench oracle comparators and the HTTP harness.

Run from the repository root:
    python3 -m unittest discover -s benchmarks/searchbench -p 'test_searchbench_oracle.py'

Needs only the standard library and the committed oracle_1m.json. The Parquet ingest test also
needs PyArrow and is skipped without it. compare_cold.py grades a saved capture against the
oracle and allows permutations inside tied BM25 and microsecond blocks. run_searchbench.py
grades each HTTP attempt and keeps the first mismatch, and sends one Arrow batch per INSERT.
"""

import contextlib
from importlib.util import find_spec
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

if __package__:
    from . import compare_cold
    from . import run_searchbench as harness
else:
    import compare_cold
    import run_searchbench as harness


class SearchBenchOracleTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = Path(__file__).with_name("oracle_1m.json")
        cls.refs = json.loads(path.read_bytes())["queries"]

    def status(self, qid, rows):
        """HTTP harness status for one attempt."""
        ref = self.refs[qid]
        return harness.verify_against_oracle(qid, ref["task"], rows, ref)[0]

    def failed(self, qid, rows):
        """compare_cold checks that did not match."""
        checks = compare_cold.compare(qid, rows, self.refs[qid])
        return [name for name, ok in checks.items() if not ok]

    def ranked(self, qid):
        sample = self.refs[qid]["top5"]
        return [[harness.ns_to_iso(x["timestamp_ns"]), x["service"], "body"] for x in sample] + [
            [harness.ns_to_iso(1758585601000000000), "other", "body"] for _ in range(95)
        ]

    def test_wrong_and_reversed_top_k_rows(self):
        rows = self.ranked("Q33")
        self.assertEqual(self.status("Q33", rows), "TOP5_MATCH")
        self.assertEqual(self.failed("Q33", rows), [])
        for bad in (rows[::-1], [rows[-1]] * 100, [["bad"]] * 100):
            self.assertEqual(self.status("Q33", bad), "MISMATCH")
            self.assertNotEqual(self.failed("Q33", bad), [])

    def test_bm25_sample_ties_and_multiplicity(self):
        rows = self.ranked("Q33")
        rows[0], rows[3] = rows[3], rows[0]  # Same score in the reference.
        self.assertEqual(self.failed("Q33", rows), [])
        rows[3] = rows[0]  # Same members, wrong multiplicity.
        self.assertEqual(self.failed("Q33", rows), ["bm25_top5_time_service"])
        rows = self.ranked("Q52")
        rows[0], rows[1] = rows[1], rows[0]  # Different scores.
        self.assertEqual(self.failed("Q52", rows), ["bm25_top5_time_service"])
        self.assertEqual(self.status("Q52", rows), "MISMATCH")

    def test_short_samples_never_match(self):
        sample = [(1, "a")] * 5
        self.assertTrue(compare_cold.sampled_matches(sample, sample, [1] * 5))
        self.assertFalse(compare_cold.sampled_matches(sample[:4], sample, [1] * 5))
        self.assertFalse(compare_cold.sampled_matches(sample[:4], sample[:4], [1] * 4))

    def test_group_keys_are_bound_to_counts_and_respect_order(self):
        rows = [[*r["keys"], r["count"]] for r in self.refs["Q54"]["ordered_rows"]]
        self.assertEqual(self.status("Q54", rows), "EXACT_MATCH")
        self.assertEqual(self.failed("Q54", rows), [])
        self.assertEqual(self.status("Q54", rows[::-1]), "MISMATCH")
        self.assertEqual(self.failed("Q54", rows[::-1]), ["group_order"])
        rows[0][0], rows[1][0] = rows[1][0], rows[0][0]
        self.assertEqual(self.status("Q54", rows), "MISMATCH")
        self.assertIn("all_group_keys_and_counts", self.failed("Q54", rows))

    def test_unordered_composite_and_minute_groups(self):
        rows = [[*r["keys"], r["count"]] for r in self.refs["Q60"]["ordered_rows"]]
        self.assertEqual(self.status("Q60", rows[::-1]), "EXACT_MATCH")
        self.assertEqual(self.failed("Q60", rows[::-1]), [])
        rows = [[*r["keys"], r["count"]] for r in self.refs["Q67"]["ordered_rows"]]
        self.assertEqual(self.failed("Q67", rows), [])
        rows[0][1] = "other"
        self.assertEqual(self.status("Q67", rows), "MISMATCH")
        self.assertEqual(self.failed("Q67", rows), ["all_group_keys_and_counts"])
        minute = [[1758585600000000000, 101481]]
        self.assertEqual(self.status("Q61", minute), "EXACT_MATCH")
        self.assertEqual(self.failed("Q61", minute), [])
        late = [[1758585600000000001, 101481]]
        self.assertEqual(self.status("Q61", late), "MISMATCH")
        self.assertNotEqual(self.failed("Q61", late), [])

    def test_ordered_recent_samples_order_and_last_timestamp(self):
        ref = self.refs["Q68"]
        rows = [[t, s, "warn", "body"] for t, s in zip(ref["top5_timestamps"], ref["top5_services"])]
        rows += [[ref["last_timestamp"], "checkout", "warn", "body"] for _ in range(95)]
        self.assertEqual(self.status("Q68", rows), "TOP5_MATCH")
        self.assertEqual(self.failed("Q68", rows), [])
        rows[1][1] = "other"
        self.assertEqual(self.status("Q68", rows), "MISMATCH")
        self.assertEqual(self.failed("Q68", rows), ["recent_top5_time_service_us"])
        rows[1][1] = ref["top5_services"][1]
        rows[-1][0] = "2025-09-23 00:00:00.000000000"
        self.assertEqual(self.status("Q68", rows), "MISMATCH")
        self.assertEqual(self.failed("Q68", rows), ["recent_last_time_us"])
        rows[-1][0] = ref["last_timestamp"]
        # The saved oracle has no middle rows. compare_cold still checks the full order.
        rows[45][0] = ref["top5_timestamps"][3]
        self.assertEqual(self.failed("Q68", rows), ["recent_descending_ns"])

    def test_unordered_recent_has_shape_only(self):
        rows = [["2025-09-23 00:00:00", "checkout", "warn", "body"]] * 100
        self.assertEqual(self.status("Q76", rows), "ROWCOUNT_ONLY")
        self.assertEqual(self.failed("Q76", rows), [])
        self.assertEqual(self.status("Q76", rows[:-1]), "MISMATCH")
        self.assertEqual(self.failed("Q76", rows[:-1]), ["row_count"])

    def test_scalar_shape_and_non_oracle_mode(self):
        self.assertEqual(self.status("Q01", [[101481]]), "EXACT_MATCH")
        self.assertEqual(self.failed("Q01", [[101481]]), [])
        # HTTP JSON may quote 64-bit integers.
        self.assertEqual(self.status("Q01", [["101481"]]), "EXACT_MATCH")
        for rows in ([[101481], [101481]], [[101481, 0]], [[101481.5]], [[True]], []):
            self.assertEqual(self.status("Q01", rows), "MISMATCH")
            self.assertNotEqual(self.failed("Q01", rows), [])
        self.assertEqual(harness.verify_against_oracle("Q01", "count", [], None), ("NO_ORACLE", ""))

    def test_first_bad_attempt_is_retained_across_rounds(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "result.json"
            args = ["run_searchbench.py", "--data-dir", tmp, "--reuse-data",
                    "--out", str(report), "--tries", "2", "--rounds", "2"]
            query = {"id": "Q01", "sql": "SELECT count()", "task": "count", "filter": "term"}
            # Row count, then round 1 (a wrong first attempt), then round 2 (two good attempts).
            responses = [(200, json.dumps({"data": [[n]]})) for n in [1000000, 0, 101481, 101481, 101481]]
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(harness.sys, "argv", args))
                server = stack.enter_context(mock.patch.object(harness, "ServerHandle"))
                stack.enter_context(mock.patch.object(harness, "parse_queries_sql", return_value=[query]))
                stack.enter_context(mock.patch.object(harness, "http_sql", side_effect=responses))
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                server.return_value.close.return_value = 0
                with self.assertRaises(SystemExit) as code:
                    harness.main()
                self.assertEqual(code.exception.code, 1)
            self.assertEqual(json.loads(report.read_text())["results"]["Q01"]["status"], "MISMATCH")

    def test_wrong_dataset_is_not_graded(self):
        with tempfile.TemporaryDirectory() as tmp:
            args = ["run_searchbench.py", "--data-dir", tmp, "--reuse-data",
                    "--out", str(Path(tmp) / "result.json")]
            query = {"id": "Q01", "sql": "SELECT count()", "task": "count", "filter": "term"}
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(harness.sys, "argv", args))
                server = stack.enter_context(mock.patch.object(harness, "ServerHandle"))
                stack.enter_context(mock.patch.object(harness, "parse_queries_sql", return_value=[query]))
                stack.enter_context(mock.patch.object(
                    harness, "http_sql", return_value=(200, json.dumps({"data": [[999999]]}))))
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                server.return_value.close.return_value = 0
                with self.assertRaisesRegex(RuntimeError, "oracle dataset"):
                    harness.main()

    @unittest.skipUnless(find_spec("pyarrow"), "requires PyArrow")
    def test_ingest_streams_nested_columns_and_honors_the_row_limit(self):
        import pyarrow as pa
        import pyarrow.parquet as pq

        fields = {k: [""] * 9 for k in ("TraceId", "SpanId", "SeverityText", "ServiceName",
                                         "ResourceSchemaUrl", "ScopeSchemaUrl", "ScopeName", "ScopeVersion")}
        fields.update({"Body": [f"line {i}" for i in range(9)], "TraceFlags": [1] * 9,
                       "SeverityNumber": [2] * 9, "Timestamp": list(range(9))})
        for field in ("ResourceAttributes", "ScopeAttributes", "LogAttributes"):
            fields[field] = pa.array([[("key", str(i))] for i in range(9)],
                                     type=pa.map_(pa.string(), pa.string()))
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Path(tmp) / "nested.parquet"
            pq.write_table(pa.table(fields), fixture, row_group_size=6)
            with contextlib.ExitStack() as stack:
                # A whole-row-group read would expand far more than one INSERT batch.
                stack.enter_context(mock.patch.object(
                    pq.ParquetFile, "read_row_group", side_effect=AssertionError("whole group")))
                insert = stack.enter_context(mock.patch.object(harness, "http_sql", return_value=(200, "")))
                stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                report = harness.ingest_parquet("local", fixture, 7, batch_size=3, skip_optimize=True)
        batches = [[json.loads(line) for line in call.args[2].splitlines()]
                   for call in insert.call_args_list]
        self.assertEqual(report["rows_ingested"], 7)
        self.assertEqual([len(batch) for batch in batches], [3, 3, 1])
        rows = [row for batch in batches for row in batch]
        for i, row in enumerate(rows):
            self.assertEqual(row["Timestamp"], harness.ns_to_iso(i))
            self.assertEqual(row["LogAttributes"], {"key": str(i)})
            self.assertEqual(row["Body"], f"line {i}")


if __name__ == "__main__":
    unittest.main()
