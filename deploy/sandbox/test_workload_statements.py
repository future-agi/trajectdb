#!/usr/bin/env python3
"""The cutover verifier runs exactly the statements of a workload file, and runs them read-only."""

import concurrent.futures
import http.server
import importlib.util
import json
import random
import re
import sys
import tempfile
import threading
import unittest
import urllib.parse
from pathlib import Path
from unittest import mock

VERIFIER = Path(__file__).resolve().parent / "shadow_cutover_verifier.py"


def _load():
    name = "scv_statements_mod"
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, VERIFIER)
        sys.modules[name] = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sys.modules[name])
    return sys.modules[name]


scv = _load()


def load(text, suffix=".sql", **kwargs):
    with tempfile.TemporaryDirectory() as td:
        path = Path(td) / f"workload{suffix}"
        path.write_bytes(text.encode("utf-8"))
        return scv.load_workload_file(path, **kwargs)


def statements(text):
    return [q.sql for q in load(text)]


class TestWorkloadFile(unittest.TestCase):
    def test_commented_out_statements_are_never_queries(self):
        query = "SELECT count(*) FROM spans"
        for comment in (
            "-- DROP TABLE tmp_a; DROP TABLE tmp_b;",
            "# DROP TABLE tmp_a; DROP TABLE tmp_b;",
            "#DROP TABLE tmp_a; DROP TABLE tmp_b;",
            "/* DROP TABLE tmp_a; DROP TABLE tmp_b; */",
            "/* DROP TABLE tmp_a;\n   DROP TABLE tmp_b;\n*/",
            "/* outer /* inner */ ; DROP TABLE tmp_b; */",
            "  \t-- it's off; DROP TABLE tmp_b;",
        ):
            with self.subTest(comment=comment):
                self.assertEqual(statements(f"{comment}\n{query};\n"), [query])
                self.assertEqual(statements(f"{query};\n{comment}\n"), [query])
                self.assertEqual(statements(f"SELECT count(*)\n{comment}\nFROM spans;")[0].split(), query.split())

    def test_semicolons_inside_quotes_and_trailing_comments_do_not_split(self):
        for query in (
            "SELECT count(*) FROM spans WHERE name = 'a;b'",
            "SELECT 'it''s; fine', 1",
            r"SELECT 'it\'s; fine', 1",
            r"SELECT 'ends with a backslash \\', 'x;y'",
            'SELECT "odd;name" FROM t',
            "SELECT `odd;name` FROM t",
            "SELECT $$a;b$$, $tag$c;$$;d$tag$",
            "SELECT '-- not a comment; really', '/* nor this; */'",
            "SELECT 'two\n\n-- lines;\nstay' AS x",
            "SELECT a - -1, attributes->'k;v' FROM t ORDER BY\n#1",
        ):
            with self.subTest(query=query):
                self.assertEqual(statements(f"{query};\nSELECT 2"), [query, "SELECT 2"])
        for comment in ("-- one; two", "--one; DROP TABLE t", "# it's; DROP TABLE t", "#! one; DROP TABLE t"):
            with self.subTest(comment=comment):
                self.assertEqual(statements(f"SELECT 1 {comment}\n, 2;"), ["SELECT 1 \n, 2"])

    def test_headers_belong_to_the_next_statement(self):
        first, second, third = load(
            "-- a note; with a semicolon\n"
            "-- name: Total; all tenants\n"
            "-- category: counts\n"
            "-- ordered: true\n"
            "SELECT count(*) FROM spans; -- name: Second\n"
            "/* name: ignored */ SELECT model FROM spans\n"
            "-- ordered: no\n"
            "ORDER BY model;\n"
            "SELECT 1 -- name: not a header\n;"
        )
        self.assertEqual(
            (first.query_id, first.name, first.category, first.ordered),
            ("S01", "Total; all tenants", "counts", True),
        )
        self.assertEqual((second.name, second.category, second.ordered), ("Second", "custom-sql", False))
        self.assertEqual((third.query_id, third.name, third.ordered), ("S03", "SQL Query 3", False))

    def test_headers_of_a_switched_off_statement_go_with_it(self):
        headers = "-- name: Old report\n-- ordered: false\n"
        for switched_off in (
            headers + "-- SELECT model FROM spans;\n",
            headers + "-- SELECT model\n-- FROM spans;\n",
            headers + "# SELECT model FROM spans;\n",
            headers + "/* SELECT model FROM spans; */\n",
            headers + "-- SELECT model FROM spans; -- replaced below\n",
            headers + "/* SELECT model FROM spans; -- old */\n",
            "-- -- name: Old report\n-- -- ordered: false\n-- SELECT model FROM spans;\n",
        ):
            with self.subTest(switched_off=switched_off):
                (query,) = load(switched_off + "SELECT kind FROM spans ORDER BY kind;")
                self.assertEqual((query.name, query.ordered), ("SQL Query 1", True))
        # A semicolon at the end of a header does not change its value.
        (query,) = load("-- name: Total;\n-- ordered: true;\nSELECT kind FROM spans;")
        self.assertEqual((query.name, query.ordered), ("Total", True))
        # A line that is switched off inside a statement leaves the headers of the statement alone.
        (query,) = load("-- name: Kept\n--\tordered: true\nSELECT kind\n-- , model;\nFROM spans;")
        self.assertEqual((query.name, query.ordered), ("Kept", True))

    def test_names_with_dollar_signs_do_not_open_a_string(self):
        wanted = ["SELECT net$usd$total FROM t", "SELECT net$usd$total FROM u"]
        self.assertEqual(statements(";\n".join(wanted)), wanted)

    def test_a_backslash_ends_the_string_when_no_endpoint_speaks_clickhouse(self):
        wanted = [
            r"SELECT s LIKE '100\%' ESCAPE '\'",
            r"SELECT E'it\'s; fine', value'\'",
            r"SELECT E'it''s \'; x', 'it''s; \', '', ''''",
            r'SELECT "a\"',
            "SELECT 2",
        ]
        self.assertEqual([q.sql for q in load(";\n".join(wanted), backslash_escapes=False)], wanted)

    def test_the_protocols_decide_how_a_backslash_is_read(self):
        class Loaded(Exception):
            pass

        def stop(**kwargs):
            raise Loaded(len(kwargs["queries"]))

        with tempfile.TemporaryDirectory() as td, mock.patch.object(scv, "run_shadow_suite", stop):
            path = Path(td) / "workload.sql"
            path.write_text(r"SELECT 'ends with \'; SELECT 'x';", encoding="utf-8")
            cmd = ["--baseline-url", "http://127.0.0.1:1", "--candidate-url", "http://127.0.0.1:1", "--workload-file", str(path)]
            with self.assertRaises(Loaded) as native:
                scv.main([*cmd, "--baseline-protocol", "trajectdb-json"])
            self.assertEqual(native.exception.args, (2,))
            with self.assertRaisesRegex(ValueError, "never closed"):
                scv.main([*cmd, "--baseline-protocol", "clickhouse-http"])

    def test_order_by_in_a_comment_does_not_count(self):
        self.assertFalse(load("SELECT 1 /* ORDER BY x */;")[0].ordered)
        self.assertTrue(load("SELECT x FROM t -- no;\nORDER BY x;")[0].ordered)

    def test_open_quotes_and_comments_are_refused_with_their_line(self):
        for text, line in (("SELECT 1;\n\nSELECT 'a;\n", 3), ("SELECT 1;\n/* DROP TABLE t;\n", 2), ("SELECT $$a;", 1)):
            with self.subTest(text=text), self.assertRaisesRegex(ValueError, rf"workload\.sql: line {line}: .* never closed"):
                load(text)
        with self.assertRaisesRegex(ValueError, r"a /\* inside a comment opens a nested one"):
            load("SELECT 1; /* logs/*.json */ SELECT 2;")

    def test_only_comments_is_an_empty_workload(self):
        with self.assertRaisesRegex(ValueError, "No executable queries"):
            load("-- SELECT 1; SELECT 2;\n;;\n/* x; */\n")

    def test_random_files_return_every_statement_and_nothing_else(self):
        rng = random.Random(7)
        parts = ["a", "'x;y'", "'it''s'", r"'\';'", '"q;n"', "`b;t`", "$$;$$", "(1, 2)", "-1", "->", "/", "*", "$"]
        noise = ["", " ", "\n", "-- DROP TABLE t; 'x\n", "/* ; ' */", "/* a /* ; */ \" */", "# DROP; \"\n", "#! x; y\n", "\n-- name: n;\n"]
        for _ in range(400):
            wanted = [" ".join(["SELECT", *rng.choices(parts, k=rng.randint(1, 6))]) for _ in range(rng.randint(1, 5))]
            text = "".join("\n" + rng.choice(noise) + "\n" + q + " " + rng.choice(noise) + ";" for q in wanted)
            self.assertEqual(statements(text), wanted, text)

    def test_jsonl_strings_keep_unicode_line_separators(self):
        lines = [
            json.dumps({"id": "A", "sql": "SELECT 'x\x85y\u2028z'"}, ensure_ascii=False),
            "# a comment",
            json.dumps({"sql": "SELECT 'a;b';"}),
        ]
        first, second = load("\r\n".join(lines) + "\r\n", ".jsonl")
        self.assertEqual((first.query_id, first.sql), ("A", "SELECT 'x\x85y\u2028z'"))
        self.assertEqual(second.sql, "SELECT 'a;b'")


class ClickHouseStandIn:
    """Follows the read-only rules and error texts of ClickHouse 25.3 for one account."""

    def __init__(self, profile_readonly=0, setting_is_locked=False, busy_for=0, probes_at_once=1):
        self.requests, self.executed_writes = [], []
        probes = threading.Barrier(probes_at_once, timeout=10)
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_POST(self):
                sql = self.rfile.read(int(self.headers["Content-Length"])).decode()
                params = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(self.path).query))
                outer.requests.append((sql, params.get("readonly")))
                if len(outer.requests) <= busy_for:
                    return self.reply(503, "Service Unavailable")
                if sql == "SELECT 1":
                    probes.wait()
                asked = int(params.get("readonly", profile_readonly))
                if asked != profile_readonly and (profile_readonly or setting_is_locked):
                    return self.reply(500, "Code: 164. DB::Exception: Cannot modify 'readonly' setting in readonly mode. (READONLY)")
                if not re.match(r"\s*(SELECT|WITH)\b", sql):
                    if asked:
                        return self.reply(500, "Code: 164. DB::Exception: u: Cannot execute query in readonly mode. (READONLY)")
                    outer.executed_writes.append(sql)
                value = str(asked) if "system.settings" in sql else "1"
                self.reply(200, json.dumps({"meta": [{"name": "v", "type": "String"}], "data": [[value]]}))

            def reply(self, status, text):
                self.send_response(status)
                self.send_header("Content-Length", str(len(text)))
                self.end_headers()
                self.wfile.write(text.encode())

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.server.shutdown()
        self.server.server_close()


class TestReadOnlyQueries(unittest.TestCase):
    WRITES = ("DROP TABLE t", "INSERT INTO t VALUES (1)", "CREATE TABLE t2 (a Int8) ENGINE = Memory")

    def _run(self, account, client=None):
        """Run one query and all writes, repeated as the timed rounds do."""
        client = client or scv.ClickHouseHttpClient(account.url)
        self.reads = [client.execute("SELECT 1 SETTINGS max_threads = 1") for _ in range(2)]
        self.writes = [client.execute(sql) for sql in self.WRITES for _ in range(3)]

    def test_ordinary_account_sends_readonly_with_every_statement(self):
        with ClickHouseStandIn() as account:
            self._run(account)
            self.assertTrue(all(r.ok for r in self.reads))
            self.assertFalse(any(w.ok for w in self.writes))
            self.assertEqual({value for _, value in account.requests}, {"2"})
            self.assertEqual(account.executed_writes, [])

    def test_accounts_with_a_read_only_profile_work_too(self):
        for profile in (1, 2):
            with self.subTest(profile=profile), ClickHouseStandIn(profile_readonly=profile) as account:
                self._run(account)
                self.assertTrue(all(r.ok for r in self.reads), self.reads[0].error)
                self.assertFalse(any(w.ok for w in self.writes))
                self.assertEqual(account.executed_writes, [])

    def test_a_writable_account_that_refuses_the_setting_runs_nothing(self):
        with ClickHouseStandIn(setting_is_locked=True) as account:
            self._run(account)
            self.assertFalse(any(r.ok for r in self.reads + self.writes))
            self.assertEqual(account.executed_writes, [])
            workload = [(sql, value) for sql, value in account.requests if sql.startswith(("DROP", "INSERT", "CREATE"))]
            self.assertEqual({value for _, value in workload}, {"2"})

    def test_an_unreachable_server_is_asked_again(self):
        client = scv.ClickHouseHttpClient("http://127.0.0.1:1", timeout=0.5)
        self.assertFalse(client.execute("SELECT 1").ok)
        with ClickHouseStandIn() as account:
            client.base_url = account.url
            self.assertTrue(client.execute("SELECT 1").ok)
            self.assertFalse(client.execute("DROP TABLE t").ok)
            self.assertEqual(account.executed_writes, [])

    def test_an_answer_that_says_nothing_about_the_account_is_not_remembered(self):
        # The first answers come from a proxy or from a server that is overloaded for a moment.
        for busy_for in (1, 2):
            with self.subTest(busy_for=busy_for), ClickHouseStandIn(profile_readonly=1, busy_for=busy_for) as account:
                client = scv.ClickHouseHttpClient(account.url)
                client.execute("SELECT 1 AS warmup")
                self._run(account, client)
                self.assertTrue(all(r.ok for r in self.reads), self.reads[0].error)
                self.assertEqual(account.executed_writes, [])

    def test_threads_do_not_wait_for_each_other(self):
        with ClickHouseStandIn(probes_at_once=2) as account:
            client = scv.ClickHouseHttpClient(account.url)
            with concurrent.futures.ThreadPoolExecutor(2) as pool:
                results = list(pool.map(client.execute, ["SELECT 1 AS a", "SELECT 1 AS b"]))
            self.assertEqual([r.error for r in results], [None, None])

    def test_native_client_marks_every_request_read_only(self):
        seen = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                seen.append(self.headers.get("X-TrajectDB-Read-Only"))
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            client = scv.TrajectDbJsonClient(f"http://127.0.0.1:{server.server_address[1]}", api_key="k")
            for sql in ("SELECT 1", *self.WRITES):
                client.execute(sql)
        finally:
            server.shutdown()
            server.server_close()
        self.assertEqual(seen, ["1"] * 4)


if __name__ == "__main__":
    unittest.main()
