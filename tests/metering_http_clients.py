"""Run with TRAJECTDB_BIN=/path/to/trajectdb python3 tests/metering_http_clients.py -v."""
import json
import os
import socket
import subprocess
import tempfile
import time
import unittest
from contextlib import contextmanager

BIN = os.getenv("TRAJECTDB_BIN", "target/debug/trajectdb")
T = "4bf92f3577b34da6a3ce929d0e0e4736"


@contextmanager
def serve(data, *extra):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        host = f"127.0.0.1:{sock.getsockname()[1]}"
    proc = subprocess.Popen([BIN, "serve", "--data", data, "--bind", host,
                             "--grpc-bind", "127.0.0.1:0", "--pg-bind", "127.0.0.1:0",
                             "--clickhouse-tcp-port", "0", "--workers", "2",
                             *extra], stdout=subprocess.DEVNULL)

    def request(path, body=None, status=None):
        cmd = ["curl", "-sS", "--noproxy", "*", "--max-time", "30", "-w", "\n%{http_code}",
               "-H", "Content-Type: application/json", "http://" + host + path]
        if body is not None:
            cmd += ["--data-binary", "@-"]
        result = subprocess.check_output(cmd, text=True, input=json.dumps(body))
        text, code = result.rsplit("\n", 1)
        if not (int(code) == status if status else 200 <= int(code) < 300):
            raise AssertionError((path, code, text))
        return json.loads(text) if text.strip() else None

    try:
        for _ in range(100):
            if proc.poll() is not None:
                raise AssertionError(f"serve exited with {proc.returncode}")
            if not subprocess.call(["curl", "-sf", "--noproxy", "*", "--max-time", "1",
                                    "http://" + host + "/healthz"], stdout=subprocess.DEVNULL):
                break
            time.sleep(0.05)
        else:
            raise AssertionError("serve not ready")
        yield request
    finally:
        proc.terminate()
        try:
            proc.wait(10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def query(request, statement):
    return request("/api/v1/query", {"query": statement}, 200)["rows"]


class Metering(unittest.TestCase):
    def test_nano_costs(self):
        expected = {"gpt-4.1": 3.5, "gpt-5": 3.5, "gpt-4.1-mini": 0.21, "gpt-4o-mini": 0.21,
                    "gpt-4.1-nano": 0.14, "gpt-5-nano": 0.09, "GPT-4.1-NANO-2025-04-14": 0.14,
                    "explicit": 0.5, "native": 0.09}
        spans = []
        for i, name in enumerate(expected, 1):
            if name == "native":
                continue
            model = name if name != "explicit" else "gpt-4.1-nano"
            attrs = [{"key": "gen_ai.request.model", "value": {"stringValue": model}},
                     {"key": "gen_ai.usage.input_tokens", "value": {"intValue": 1_000_000}},
                     {"key": "gen_ai.usage.output_tokens", "value": {"intValue": 100_000}}]
            if name == "explicit":
                attrs.append({"key": "gen_ai.usage.cost_usd", "value": {"doubleValue": 0.5}})
            spans.append(dict(traceId=T, spanId=f"{i:016x}", name=name, attributes=attrs,
                              startTimeUnixNano="1733990000000000000",
                              endTimeUnixNano="1733990001000000000"))
        with tempfile.TemporaryDirectory() as data:
            for restart in (False, True):
                with serve(data) as request:
                    if not restart:
                        request("/v1/traces", {"resourceSpans": [{"scopeSpans": [{"spans": spans}]}]})
                        request("/api/v1/spans", [dict(trace_id=T, span_id="00f067aa0ba902c5",
                                                       name="native", kind="LLM", model="gpt-5-nano",
                                                       input_tokens=1_000_000, output_tokens=100_000)])
                    rows = query(request, "SELECT name, cost_usd FROM spans")
                    self.assertCountEqual([r["name"] for r in rows], expected.keys())
                    for row in rows:
                        with self.subTest(restart=restart, name=row["name"]):
                            self.assertAlmostEqual(row["cost_usd"], expected[row["name"]], delta=1e-9)


if __name__ == "__main__":
    unittest.main()
