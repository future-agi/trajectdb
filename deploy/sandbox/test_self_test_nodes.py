#!/usr/bin/env python3
"""A node of the cutover verifier's self-test takes requests as soon as `start()` returns."""

import importlib.util
import os
import sys
import tempfile
import unittest
from pathlib import Path

VERIFIER = Path(__file__).resolve().parent / "shadow_cutover_verifier.py"
# Opens the health port at once and the main port a second later, as a busy server may do.
SLOW_SERVER = '''\
#!{python}
import http.server, sys, threading, time
class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self): self.send_response(200); self.send_header("Content-Length", "0"); self.end_headers()
def serve(flag):
    host, port = sys.argv[sys.argv.index(flag) + 1].rsplit(":", 1)
    http.server.ThreadingHTTPServer((host, int(port)), Handler).serve_forever()
threading.Thread(target=serve, args=("--health-bind",), daemon=True).start()
time.sleep(1.0)
serve("--bind")
'''


def _load():
    name = "scv_nodes_mod"
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, VERIFIER)
        sys.modules[name] = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sys.modules[name])
    return sys.modules[name]


@unittest.skipUnless(os.name == "posix", "the stand-in server is a script with a shebang line")
class TestSelfTestNodes(unittest.TestCase):
    def test_start_waits_for_the_main_port(self):
        scv = _load()
        with tempfile.TemporaryDirectory() as td:
            binary = Path(td) / "trajectdb"
            binary.write_text(SLOW_SERVER.format(python=sys.executable), encoding="utf-8")
            binary.chmod(0o755)
            node = scv.EphemeralTrajectDbNode(binary, "baseline")
            self.addCleanup(node.stop)
            node.start(startup_timeout_secs=30.0)
            status, _ = scv._http_request(f"{node.base_url}/readyz", method="GET", timeout=5.0)
        self.assertEqual(status, 200)


if __name__ == "__main__":
    unittest.main()
