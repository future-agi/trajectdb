#!/usr/bin/env python3
"""The final audit of the chaos soak reads shards of any size and always leaves a report."""

import importlib.util
import json
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

RUNNER = Path(__file__).resolve().parents[2] / "deploy" / "chaos" / "chaos_soak_runner.py"


def _load():
    name = "chaos_audit_mod"
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, RUNNER)
        sys.modules[name] = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sys.modules[name])
    return sys.modules[name]


chaos = _load()


class ShardStandIn:
    """Answers the audit SQL from SQLite and, like a server, refuses to keep too many ordered rows."""

    def __init__(self, rows, max_kept_rows, fail_after=None):
        self.db = sqlite3.connect(":memory:", check_same_thread=False)
        self.db.execute("CREATE TABLE spans (start_ns INTEGER, span_id TEXT, trace_id TEXT)")
        self.db.executemany("INSERT INTO spans VALUES (?, ?, ?)", rows)
        self.max_kept_rows = max_kept_rows
        self.fail_after = fail_after
        self.queries = []

    def http_json(self, _port, _method, _path, body=None, headers=None, timeout=0.0):
        sql = body["sql"]
        self.queries.append(sql)
        if self.fail_after is not None and len(self.queries) > self.fail_after:
            return 503, b'{"error":"shard is gone"}'
        limit = int(re.search(r"LIMIT (\d+)", sql).group(1))
        offset = re.search(r"OFFSET (\d+)", sql)
        if limit + (int(offset.group(1)) if offset else 0) > self.max_kept_rows:
            return 429, b'{"error":"query exceeded max_query_memory_bytes budget"}'
        cursor = self.db.execute(sql)
        columns = [c[0] for c in cursor.description]
        return 200, json.dumps({"columns": columns, "rows": cursor.fetchall()}).encode()


class TestAuditPaging(unittest.TestCase):
    PAGE = 50

    def _collect(self, rows, max_kept_rows=None, **kwargs):
        stand_in = ShardStandIn(rows, max_kept_rows or 2 * self.PAGE, **kwargs)
        with tempfile.TemporaryDirectory() as td:
            oracle = chaos.ExternalWriteOracle(Path(td) / "oracle.sqlite")
            try:
                oracle.record_acked_batch(sorted({(sid, tid) for _, sid, tid in rows}))
                with mock.patch.object(chaos, "http_json", stand_in.http_json):
                    count = chaos.collect_shard_spans_into_oracle(1, oracle, page_size=self.PAGE)
                return count, oracle.audit_zero_loss(), stand_in
            finally:
                oracle.close()

    def _assert_complete(self, rows, **kwargs):
        count, audit, stand_in = self._collect(rows, **kwargs)
        self.assertEqual(count, len(rows))
        self.assertEqual(audit["observed_spans"], len({(sid, tid) for _, sid, tid in rows}))
        self.assertEqual(audit["lost_acknowledged_spans"], 0)
        self.assertEqual(audit["lost_acknowledged_traces"], 0)
        return stand_in

    @staticmethod
    def _rows(count, start=lambda i: 1_790_000_000_000_000_000 + i):
        return [(start(i), f"{i + 1:016x}", f"{i // 4 + 1:032x}") for i in range(count)]

    def test_shard_far_larger_than_the_query_memory_budget(self):
        # The budget holds two pages. Paging with OFFSET fails on the third.
        stand_in = self._assert_complete(self._rows(20 * self.PAGE + 7))
        self.assertFalse([q for q in stand_in.queries if "OFFSET" in q])
        self.assertLessEqual(len(stand_in.queries), 22)

    def test_sizes_around_a_page_border(self):
        for count in (0, 1, self.PAGE - 1, self.PAGE, self.PAGE + 1, 2 * self.PAGE, 2 * self.PAGE + 1):
            with self.subTest(count=count):
                self._assert_complete(self._rows(count))

    def test_equal_start_times_across_page_borders(self):
        for group in (2, 3, 7, self.PAGE - 1):
            with self.subTest(group=group):
                self._assert_complete(self._rows(11 * self.PAGE, start=lambda i, g=group: i // g))

    def test_more_equal_start_times_than_one_page(self):
        rows = self._rows(30, start=lambda i: i) + [
            (1000, f"{i:016x}", f"{i:032x}") for i in range(10_000, 10_000 + 3 * self.PAGE)
        ]
        rows += [(2000 + i, f"{i:016x}", f"{i:032x}") for i in range(20_000, 20_000 + 2 * self.PAGE)]
        self._assert_complete(rows, max_kept_rows=5 * self.PAGE)

    def test_same_span_id_under_two_traces_at_a_page_border_is_seen(self):
        rows = self._rows(3 * self.PAGE)
        edge_ns, edge_sid, _ = rows[self.PAGE - 1]
        rows.append((edge_ns, edge_sid, "f" * 32))
        _, audit, _ = self._collect(rows)
        self.assertEqual(audit["observed_spans"], len(rows))
        self.assertEqual(audit["wrong_trace_spans"], 1)

    def test_a_refused_page_is_an_error_not_a_short_shard(self):
        with self.assertRaisesRegex(RuntimeError, "HTTP 503"):
            self._collect(self._rows(5 * self.PAGE), fail_after=2)


# A stand-in for the server binary: the routes the runner uses, spans kept in memory.
FAKE_SERVER = '''\
#!{python}
import http.server, json, re, sqlite3, sys, threading
args = dict(zip(sys.argv[2::2], sys.argv[3::2]))
host, port = args["--bind"].rsplit(":", 1)
shard = args.get("--node-id", "coordinator")
urls = [s.split("=", 1)[1] for s in args.get("--shards", "").split(",") if s]
db = sqlite3.connect(":memory:", check_same_thread=False)
db.execute("CREATE TABLE spans (start_ns INTEGER, span_id TEXT, trace_id TEXT)")
lock = threading.Lock()

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def reply(self, status, body):
        raw = json.dumps(body).encode()
        self.send_response(status); self.send_header("Content-Length", str(len(raw))); self.end_headers()
        self.wfile.write(raw)
    def do_GET(self): self.reply(200, {{}})
    def do_POST(self):
        raw = self.rfile.read(int(self.headers["Content-Length"])); body = json.loads(raw)
        if urls and self.path == "/api/v1/spans":
            import urllib.request
            by = {{u: [s for s in body["spans"] if int(s["trace_id"], 16) % len(urls) == i] for i, u in enumerate(urls)}}
            for u, spans in by.items():
                if spans:
                    urllib.request.urlopen(urllib.request.Request(u + self.path, json.dumps({{"spans": spans}}).encode()), timeout=5)
            return self.reply(200, {{}})
        if self.path == "/api/v1/spans":
            with lock:
                db.executemany("INSERT INTO spans VALUES (?, ?, ?)", [(s["start_ns"], s["span_id"], s["trace_id"]) for s in body["spans"]])
            return self.reply(200, {{}})
        sql = body.get("sql", "")
        if sql == "VERIFY INTEGRITY":
            return self.reply(200, {{"columns": ["healthy", "corruptions"], "rows": [[True, 0]]}})
        if "FROM spans" in sql and "ORDER BY start_ns ASC" in sql:
            if shard == {broken!r}:
                return self.reply(429, {{"error": "query exceeded max_query_memory_bytes budget"}})
            with lock:
                cur = db.execute(sql)
                return self.reply(200, {{"columns": [c[0] for c in cur.description], "rows": cur.fetchall()}})
        if "COUNT(*) AS cnt" in sql and shard == {broken!r}:
            return self.reply(503, {{"error": "no shard answers"}})
        self.reply(200, {{"columns": ["cnt"], "rows": [[1]]}})

http.server.ThreadingHTTPServer((host, int(port)), Handler).serve_forever()
'''


@unittest.skipUnless(os.name == "posix", "the stand-in server is a script with a shebang line")
class TestReportIsAlwaysWritten(unittest.TestCase):
    def test_a_failed_audit_step_is_reported_and_a_clean_run_passes(self):
        with tempfile.TemporaryDirectory() as td:
            runs = {}
            # Every run lasts at least five seconds, so start them side by side.
            for name, broken in (("clean", "none"), ("broken", "chaos-shard-1"), ("no-count", "coordinator")):
                binary = Path(td) / f"{name}-server"
                binary.write_text(FAKE_SERVER.format(python=sys.executable, broken=broken), encoding="utf-8")
                binary.chmod(0o755)
                report = Path(td) / f"{name}.json"
                cmd = [
                    sys.executable, str(RUNNER), "--binary", str(binary), "--duration-secs", "5", "--shards", "2",
                    "--kill-interval-secs", "60", "--writers", "1", "--readers", "1",
                    "--work-dir", str(Path(td) / name), "--report-path", str(report),
                ]
                proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
                runs[name] = (proc, report)
            results = {}
            for name, (proc, report) in runs.items():
                out, _ = proc.communicate(timeout=90)
                self.assertTrue(report.is_file(), f"{name}: no report\n{out}")
                results[name] = (proc.returncode, json.loads(report.read_text(encoding="utf-8")), out)

        code, report, out = results["clean"]
        self.assertEqual((code, report["status"], report["failures"]), (0, "PASS", []), out)
        self.assertTrue(report["durability"]["audit_complete"])
        self.assertGreater(report["durability"]["acked_spans"], 0)
        self.assertEqual(sum(report["durability"]["per_shard_span_counts"]), report["durability"]["acked_spans"])

        code, report, out = results["broken"]
        self.assertEqual((code, report["status"]), (1, "FAIL"), out)
        self.assertFalse(report["durability"]["audit_complete"])
        self.assertIsNone(report["durability"]["per_shard_span_counts"][1])
        self.assertRegex(report["failures"][0], r"^durability audit of shard-1 did not finish: .*HTTP 429")
        # Spans that could not be read are unknown. The report must not call them lost.
        self.assertFalse([f for f in report["failures"] if "DATA LOSS" in f])
        self.assertIsNone(report["durability"]["lost_acknowledged_spans"])
        self.assertIsNone(report["durability"]["lost_acknowledged_traces"])
        self.assertEqual(report["durability"]["sample_lost_span_ids"], [])
        # What the run measured is in the report.
        self.assertGreater(report["workload"]["queries_ok"], 0)
        self.assertGreater(report["memory"]["samples_total"], 0)
        self.assertTrue(report["integrity"]["all_shards_healthy"])

        code, report, out = results["no-count"]
        self.assertEqual((code, report["status"], len(report["failures"])), (1, "FAIL", 1), out)
        self.assertRegex(report["failures"][0], r"^coordinator span count did not finish: .*HTTP 503")
        self.assertIsNone(report["durability"]["coordinator_total_count"])
        self.assertEqual(report["durability"]["lost_acknowledged_spans"], 0)


if __name__ == "__main__":
    unittest.main()
