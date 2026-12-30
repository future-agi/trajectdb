#!/usr/bin/env python3
"""shadow_cutover_verifier.py: odd answers fail one query, and storage sizes cover the same table."""

import contextlib
import io
import json
import sqlite3
import sys
import tempfile
import threading
import unittest
import urllib.parse
from datetime import date
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import shadow_cutover_verifier as scv  # noqa: E402


class _Handler(BaseHTTPRequestHandler):
    def _answer(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8")
        status, answer = self.server.answer(self.command, self.path, body)
        raw = json.dumps(answer).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    do_GET = do_POST = _answer

    def log_message(self, *_args):
        pass


class _ServerCase(unittest.TestCase):
    def serve(self, answer):
        """Run answer(method, path, body) -> (status, JSON value) as an HTTP server and return its URL."""
        server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        server.daemon_threads = True
        server.answer = answer
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True).start()
        return f"http://127.0.0.1:{server.server_port}"

    def scorecard(self, *args, queries=("SELECT 1",)):
        """Run main() and return (exit code, JSON scorecard, Markdown scorecard)."""
        with tempfile.TemporaryDirectory() as td:
            workload, report = Path(td) / "w.jsonl", Path(td) / "scores.json"
            workload.write_text("".join(json.dumps({"sql": q}) + "\n" for q in queries), encoding="utf-8")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = scv.main([
                    *args, "--workload-file", str(workload), "--iterations", "1", "--warmup", "0",
                    "--json-out", str(report),
                ])
            return code, json.loads(report.read_text(encoding="utf-8")), out.getvalue()


class TestUnexpectedAnswers(_ServerCase):
    def test_unexpected_duckdb_http_answers_fail_the_query_and_still_write_the_scorecard(self):
        candidate = self.serve(lambda *_: (200, {"columns": ["x"], "rows": []}))
        for answer in (
            {"rows": 3}, {"rows": {}}, {"rows": ""}, {"meta": None, "data": None}, {"meta": [], "data": {}}, [1, 2],
            {"error": "boom", "rows": []}, {"exception": {"code": 1}, "rows": []},
        ):
            with self.subTest(answer=answer):
                url = self.serve(lambda *_, answer=answer: (200, answer))
                code, result, _ = self.scorecard(
                    "--baseline-url", url, "--baseline-protocol", "duckdb", "--candidate-url", candidate
                )
                self.assertEqual(code, 1)
                self.assertEqual(result["verdict"], "NO-GO")
                self.assertEqual(result["queries"][0]["baseline_errors"], 1)

    def test_an_error_text_with_http_200_is_never_an_empty_result(self):
        error = self.serve(lambda *_: (200, {"error": "boom", "columns": [], "rows": [], "meta": [], "data": []}))
        plain = self.serve(lambda *_: (200, {"error": None, "exception": "", "columns": ["v"], "rows": [[1]],
                                             "meta": [{"name": "v", "type": "UInt8"}], "data": [[1]]}))
        for client in (scv.TrajectDbJsonClient, scv.ClickHouseHttpClient, scv.DuckDbClient):
            with self.subTest(client=client.__name__):
                res = client(error).execute("SELECT 1")
                self.assertFalse(res.ok)
                self.assertIn("boom", res.error)
                res = client(plain).execute("SELECT 1")
                self.assertTrue(res.ok, res.error)
                self.assertEqual(res.rows, [[1]])

    def test_a_cell_that_cannot_be_compared_fails_only_its_query(self):
        class Fake(scv.QueryClient):
            def execute(self, sql):
                cell = {date(2025, 1, 1): 1} if sql == "A" else 7
                return scv.QueryExecResult(ok=True, latency_ms=1.0, columns=["v"], rows=[[cell]], row_count=1)

        specs = [scv.QuerySpec(query_id=q, name=q, category="c", sql=q, ordered=True) for q in "AB"]
        cards = scv.run_shadow_suite(Fake(), Fake(), specs, iterations=1, warmup=0)[0]
        self.assertEqual(
            {c.query_id: (c.parity_passed, c.match_mode == "COMPARE_ERROR") for c in cards},
            {"A": (False, True), "B": (True, False)},
        )


class TestStorageScope(_ServerCase):
    PARTS = (
        ("telemetry", "spans", 100, 1), ("telemetry", "spans", 50, 0), ("telemetry", "scores", 7, 1),
        ("other", "spans", 1000, 1), ("system", "query_log", 5000, 1),
    )

    def _clickhouse(self, stats_status=404, stats_body=None):
        """A ClickHouse stand-in that runs the storage query for real, on a system.parts table in SQLite."""
        self.part_queries = 0

        def answer(method, path, body):
            if path.startswith("/api/v1/stats"):
                return stats_status, stats_body
            if "system.parts" not in body:
                return 200, {"meta": [{"name": "1", "type": "UInt8"}], "data": [[1]]}
            self.part_queries += 1
            database = urllib.parse.parse_qs(urllib.parse.urlsplit(path).query).get("database", ["default"])[0]
            con = sqlite3.connect(":memory:")
            con.execute("ATTACH ':memory:' AS system")
            con.execute('CREATE TABLE system.parts (database, "table", bytes_on_disk, active)')
            con.executemany("INSERT INTO system.parts VALUES (?, ?, ?, ?)", self.PARTS)
            con.create_function("currentDatabase", 0, lambda: database)
            total = con.execute(body.replace("table =", '"table" =')).fetchone()[0]
            con.close()
            return 200, {"meta": [{"name": "bytes", "type": "UInt64"}], "data": [[str(total or 0)]]}

        return self.serve(answer)

    def test_baseline_storage_counts_only_the_spans_table_of_the_baseline_database(self):
        url = self._clickhouse()
        for database, expected in (("telemetry", 100), ("empty", None)):
            with self.subTest(database=database):
                client = scv.ClickHouseHttpClient(url, database=database)
                self.assertEqual(client.probe_storage_bytes(), (expected, None, None))

    def test_system_parts_is_asked_only_when_the_server_is_not_trajectdb(self):
        for status in (401, 403, 500, 503):
            with self.subTest(status=status):
                url = self._clickhouse(status, {"error": "no"})
                self.assertEqual(scv.ClickHouseHttpClient(url).probe_storage_bytes(), (None, None, None))
                self.assertEqual(self.part_queries, 0)
        with self.subTest("a stats request without an answer"):
            url = self._clickhouse()
            real = scv._http_request

            def late(url, **kwargs):
                if url.endswith("/api/v1/stats"):
                    raise TimeoutError("late")
                return real(url, **kwargs)

            with mock.patch.object(scv, "_http_request", late):
                self.assertEqual(scv.ClickHouseHttpClient(url).probe_storage_bytes(), (None, None, None))
            self.assertEqual(self.part_queries, 0)
        with self.subTest("a page that is no stats answer"):
            url = self._clickhouse(200, ["Ok."])
            client = scv.ClickHouseHttpClient(url, database="telemetry")
            self.assertEqual(client.probe_storage_bytes(), (100, None, None))

    def _probe_both(self, stats):
        url = self._clickhouse(200, stats)
        found = {client(url).probe_storage_bytes() for client in (scv.ClickHouseHttpClient, scv.TrajectDbJsonClient)}
        self.assertEqual(self.part_queries, 0)
        self.assertEqual(len(found), 1, found)
        return found.pop()

    def test_one_node_counts_the_text_that_ingest_moved_out_of_the_segments(self):
        node = {"columnar_disk_bytes": 100, "merkle_physical_bytes": 900, "total_spans": 5, "columnar_segments": 2}
        self.assertEqual(self._probe_both(node), (1000, 5, 2))
        for missing in ("columnar_disk_bytes", "merkle_physical_bytes"):
            with self.subTest(missing=missing):
                partial = {k: v for k, v in node.items() if k != missing}
                self.assertEqual(self._probe_both(partial), (None, 5, 2))

    def test_a_coordinator_is_never_measured_through_system_parts(self):
        def shard(disk, packs, segments):
            stats = {"columnar_disk_bytes": disk, "merkle_physical_bytes": packs, "columnar_segments": segments}
            return {"shard_id": 0, "stats": stats}

        both = {"role": "coordinator", "total_spans": 9, "failed_shards": 0, "shards": [shard(100, 20, 3), shard(200, 30, 4)]}
        # The same tuple order as for one node: the span total is not the segment count.
        self.assertEqual(self._probe_both(both), (350, 9, 7))
        for label, change in (
            ("failed shard", {"failed_shards": 1}),
            ("no shards", {"shards": []}),
            ("shard without the field", {"shards": [shard(100, 20, 3), {"shard_id": 1, "stats": {}}]}),
        ):
            with self.subTest(label):
                self.assertEqual(self._probe_both({**both, **change}), (None, 9, None))

    def test_no_ratio_when_the_baseline_is_a_whole_duckdb_file(self):
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "b.duckdb"
            db.write_bytes(b"x" * 4000)
            args = ("--baseline-url", f"duckdb://{db}", "--baseline-protocol", "duckdb")
            with mock.patch.object(scv, "run_shadow_suite", return_value=([], [], [], 0, 0)), mock.patch.object(
                scv.TrajectDbJsonClient, "probe_storage_bytes", return_value=(1000, 10, 1)
            ):
                _, whole_file, text = self.scorecard(*args)
                _, explicit, explicit_text = self.scorecard(*args, "--baseline-storage-bytes", "3000")
        self.assertEqual(whole_file["storage_and_tco"]["baseline_measured_bytes"], 4000)
        self.assertIsNone(whole_file["storage_and_tco"]["measured_compression_ratio"])
        self.assertIn("scope: whole DuckDB file", text)
        self.assertEqual(explicit["storage_and_tco"]["measured_compression_ratio"], 3.0)
        self.assertNotIn("whole DuckDB file", explicit_text)


if __name__ == "__main__":
    unittest.main()
