#!/usr/bin/env python3
"""shadow_cutover_verifier.py sends the credentials it was given, whatever the wire protocol."""

import contextlib
import io
import json
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import shadow_cutover_verifier as scv  # noqa: E402

KEY = "k-test"


class _Server(ThreadingHTTPServer):
    """Answers both query protocols, and 401 without the key in X-API-Key."""

    daemon_threads = True

    def __init__(self):
        self.requests = []
        super().__init__(("127.0.0.1", 0), _Handler)


class _Handler(BaseHTTPRequestHandler):
    def _reply(self, status, body):
        raw = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        self._reply(404, {})

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.server.requests.append(self.headers.items())
        if self.headers.get_all("X-API-Key") != [KEY]:
            self._reply(401, {"error": "unauthorized"})
        elif self.path.startswith("/api/v1/query"):
            self._reply(200, {"columns": ["v"], "rows": [[1]]})
        else:
            self._reply(200, {"meta": [{"name": "v", "type": "UInt8"}], "data": [[1]]})

    def log_message(self, *_args):
        pass


class TestVerifierCredentials(unittest.TestCase):
    def setUp(self):
        self.server = _Server()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        threading.Thread(target=self.server.serve_forever, args=(0.02,), daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def test_candidate_api_key_is_sent_with_every_protocol(self):
        for protocol in ("clickhouse-http", "trajectdb-http", "trajectdb-json"):
            with self.subTest(protocol=protocol):
                res = scv._build_client(self.url, protocol, api_key=KEY).execute("SELECT 1")
                self.assertTrue(res.ok, res.error)
        auto = scv._build_client("http://db.example:8123", "auto", api_key=KEY)
        self.assertIsInstance(auto, scv.ClickHouseHttpClient)
        self.assertEqual(auto.headers["X-API-Key"], KEY)
        # ClickHouse refuses an Authorization header next to its own credential headers.
        self.assertNotIn("Authorization", auto.headers)
        self.assertNotIn("X-API-Key", scv._build_client(self.url, "clickhouse-http").headers)

        # An explicit header wins in any letter case, and the server sees one key only.
        for protocol in ("clickhouse-http", "trajectdb-http", "trajectdb-json"):
            for name in ("X-API-Key", "x-api-key", "X-Api-Key"):
                with self.subTest(protocol=protocol, header=name):
                    self.server.requests.clear()
                    client = scv._build_client(self.url, protocol, api_key="other", headers={name: KEY})
                    res = client.execute("SELECT 1")
                    self.assertTrue(res.ok, res.error)
                    sent = str(self.server.requests)
                    self.assertIn(KEY, sent)
                    self.assertNotIn("other", sent)

    def test_main_authenticates_both_sides(self):
        with tempfile.TemporaryDirectory() as td:
            workload = Path(td) / "w.jsonl"
            workload.write_text(json.dumps({"id": "Q1", "name": "one", "sql": "SELECT 1"}) + "\n", encoding="utf-8")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = scv.main([
                    "--baseline-url", self.url, "--baseline-protocol", "trajectdb-json",
                    "--baseline-user", "admin", "--baseline-password", KEY,
                    "--candidate-url", self.url, "--candidate-protocol", "clickhouse-http",
                    "--candidate-api-key", KEY,
                    "--workload-file", str(workload), "--iterations", "1", "--warmup", "0",
                ])
        self.assertEqual(code, 0, out.getvalue())


if __name__ == "__main__":
    unittest.main()
