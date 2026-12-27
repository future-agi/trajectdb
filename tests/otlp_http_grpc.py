"""Local CLI tests with the official OpenTelemetry trace service client.

Requires grpcio, opentelemetry-proto and googleapis-common-protos.
Run TRAJECTDB_BIN=target/debug/trajectdb python3 tests/otlp_http_grpc.py -v
"""

import http.client
import json
import os
import socket
import subprocess
import tempfile
import time
import unittest

import grpc
from google.rpc.status_pb2 import Status
from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import (
    ExportTraceServiceRequest,
    ExportTraceServiceResponse,
)
from opentelemetry.proto.collector.trace.v1.trace_service_pb2_grpc import TraceServiceStub

PROTO = "application/x-protobuf"
JSON = "application/json"


def loopback():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return f"127.0.0.1:{sock.getsockname()[1]}"


def request(addr, path, data=None, content_type=JSON, **headers):
    client = http.client.HTTPConnection(addr, timeout=15)
    try:
        headers["Content-Type"] = content_type
        client.request("GET" if data is None else "POST", path, data, headers)
        resp = client.getresponse()
        return resp.status, resp.headers, resp.read()
    finally:
        client.close()


def stop(proc):
    if proc.poll() is None:
        proc.kill()
    proc.wait(timeout=10)


def export(trace_ids, span_number=1):
    batch = ExportTraceServiceRequest()
    scope = batch.resource_spans.add().scope_spans.add()
    for trace_id in trace_ids:
        scope.spans.add(
            name="chat", trace_id=bytes.fromhex(trace_id), span_id=span_number.to_bytes(8, "big"),
            start_time_unix_nano=1700000000000000000,
            end_time_unix_nano=1700000000001000000,
        )
    return batch.SerializeToString()


class Otlp(unittest.TestCase):
    def start(self, command="serve", *args):
        addr = loopback()
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        binary = os.path.abspath(os.environ.get("TRAJECTDB_BIN", "target/debug/trajectdb"))
        cmd = [binary, command, "--bind", addr, "--workers", "2", *args]
        if command == "serve":
            cmd.extend(["--data", directory.name])
        else:
            cmd.extend(["--state-dir", directory.name])
        proc = subprocess.Popen(cmd, cwd=directory.name, stdout=subprocess.DEVNULL)
        self.addCleanup(stop, proc)
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline and proc.poll() is None:
            try:
                if request(addr, "/health")[0] == 200:
                    return addr, proc
            except OSError:
                time.sleep(0.05)
        self.fail(f"CLI failed to start: {cmd}")

    def query(self, addr, sql):
        code, _, body = request(addr, "/api/v1/query", json.dumps({"query": sql}))
        self.assertEqual(code, 200, body)
        return json.loads(body)["rows"]

    def test_string_ids(self):
        expected = (
            "550e8400-e29b-41d4-a716-446655440000",
            "01J9Z4K8M2P5Q7R9S1T3V5W7X9",
            "parent-observation-id",
        )
        canonical = ("11" * 16, "22" * 8, "33" * 8)
        batch = ExportTraceServiceRequest()
        resource = batch.resource_spans.add()
        scope = resource.scope_spans.add()
        attributes = [resource.resource.attributes, scope.scope.attributes]
        for name, ids in [
            ("string", [s.encode() for s in expected]),
            ("canonical", [bytes.fromhex(s) for s in canonical]),
        ]:
            span = scope.spans.add(
                name=name, trace_id=ids[0], span_id=ids[1], parent_span_id=ids[2],
                start_time_unix_nano=1700000000000000000,
                end_time_unix_nano=1700000000001000000,
            )
            attributes.append(span.attributes)
        for attrs in attributes:
            for key in ("trace_id", "span_id", "parent_span_id"):
                attrs.add(key=f"__trajectdb_raw_{key}").value.string_value = "spoof"

        for transport in ("HTTP", "gRPC"):
            with self.subTest(transport=transport):
                grpc_addr = loopback()
                addr, _ = self.start("serve", "--grpc-bind", grpc_addr)
                if transport == "HTTP":
                    code, _, body = request(addr, "/v1/traces", batch.SerializeToString(), PROTO)
                    self.assertEqual(code, 200, body)
                else:
                    with grpc.insecure_channel(grpc_addr) as channel:
                        resp = TraceServiceStub(channel).Export(batch, timeout=10)
                        self.assertEqual(resp.SerializeToString(), b"")
                rows = self.query(addr, "SELECT trace_id, span_id, parent_span_id FROM spans")
                self.assertNotIn("spoof", json.dumps(rows))
                self.assertCountEqual(
                    [(r["trace_id"], r["span_id"], r["parent_span_id"]) for r in rows],
                    [expected, canonical],
                )

    def decode(self, reply):
        code, headers, body = reply
        self.assertEqual(code, 200, body)
        self.assertEqual(headers.get_content_type(), PROTO, body)
        return ExportTraceServiceResponse.FromString(body)

    def test_standalone(self):
        addr, _ = self.start()
        trace_id = "44" * 16
        for ct in [PROTO, "application/octet-stream"]:
            with self.subTest(content_type=ct):
                reply = request(addr, "/v1/traces", export([trace_id]), ct, Accept=JSON)
                self.assertFalse(self.decode(reply).HasField("partial_success"))
        code, _, body = request(addr, f"/api/v1/traces/{trace_id}")
        self.assertEqual(code, 200, body)
        self.assertIn(trace_id.encode(), body)
        self.assertIn(b"chat", body)

    def coordinator(self):
        a, _ = self.start()
        b, proc = self.start()
        coord, _ = self.start("coordinator", "--shards", f"0=http://{a},1=http://{b}")
        return coord, a, b, proc

    def test_controls_and_errors(self):
        coord, shard, _, _ = self.coordinator()
        data = json.dumps({"resourceSpans": [{"scopeSpans": [{"spans": [{
            "traceId": "aa" * 16, "spanId": "bb" * 8, "name": "json",
        }]}]}]})
        for addr in (shard, coord):
            with self.subTest(addr=addr, case="json"):
                code, headers, body = request(addr, "/v1/traces", data, JSON, Accept=PROTO)
                self.assertEqual(code, 200, body)
                self.assertEqual(headers.get_content_type(), JSON)
                if addr == shard:
                    self.assertEqual(json.loads(body)["acceptedSpans"], 1)
            for data_in, extra, expected in [
                (b"\x0a\x80", {}, 400),
                (b"", {"Content-Encoding": "unsupported"}, 415),
                (b"", {"X-TrajectDB-Read-Only": "1"}, 403),
            ]:
                with self.subTest(addr=addr, case=expected):
                    code, headers, body = request(addr, "/v1/traces", data_in, PROTO, **extra)
                    self.assertEqual(code, expected, body)
                    self.assertEqual(headers.get_content_type(), PROTO, body)
                    status = Status.FromString(body)
                    self.assertEqual(status.code, 7 if expected == 403 else 3)
                    self.assertTrue(status.message)
        key = {"Idempotency-Key": "repeat"}
        code, _, body = request(shard, "/v1/traces", data, JSON, **key)
        self.assertEqual(code, 200, body)
        replay = request(shard, "/v1/traces", export(["aa" * 16]), PROTO, **key)
        self.assertEqual(replay[1].get("X-Idempotency-Replayed"), "true")
        self.assertFalse(self.decode(replay).HasField("partial_success"))

        reverse_key = {"Idempotency-Key": "repeat-other-way"}
        initial = request(shard, "/v1/traces", export(["cc" * 16]), PROTO, **reverse_key)
        self.assertFalse(self.decode(initial).HasField("partial_success"))
        code, headers, body = request(shard, "/v1/traces", data, JSON, **reverse_key)
        self.assertEqual(code, 200, body)
        self.assertEqual(headers.get("X-Idempotency-Replayed"), "true")
        self.assertEqual(headers.get_content_type(), JSON)
        self.assertEqual(json.loads(body)["partialSuccess"], {})

    def test_coordinator(self):
        coord, a, b, proc = self.coordinator()
        with self.subTest(case="empty"):
            empty = request(coord, "/v1/traces", b"", PROTO)
            self.assertFalse(self.decode(empty).HasField("partial_success"))
        ids = [f"{i:032x}" for i in range(1, 25)]
        reply = request(coord, "/v1/traces", export(ids), PROTO, Accept=PROTO)
        with self.subTest(case="full"):
            self.assertFalse(self.decode(reply).HasField("partial_success"))

        # Measure the real shard assignment before stopping one of them.
        live, down = [
            [r["trace_id"] for r in self.query(addr, "SELECT trace_id FROM spans")]
            for addr in (a, b)
        ]
        self.assertTrue(live and down)
        self.assertCountEqual(live + down, ids)
        stop(proc)
        with self.subTest(case="mixed", routed_to_stopped=len(down)):
            reply = request(coord, "/v1/traces", export(ids, 2), PROTO)
            partial = self.decode(reply).partial_success
            self.assertEqual(partial.rejected_spans, len(down))
            self.assertTrue(partial.error_message)
            self.assertEqual(len(self.query(a, "SELECT span_id FROM spans")), 2 * len(live))
            print(f"shard accepted {len(live)}, partial_success rejected {partial.rejected_spans}")
        with self.subTest(case="mixed JSON"):
            spans = [{"traceId": tid, "spanId": "ab" * 8, "name": "json"} for tid in ids]
            data = json.dumps({"resourceSpans": [{"scopeSpans": [{"spans": spans}]}]})
            code, headers, body = request(coord, "/v1/traces", data, JSON, Accept=PROTO)
            self.assertEqual(code, 200, body)
            self.assertEqual(headers.get_content_type(), JSON)
            partial = json.loads(body)["partialSuccess"]
            self.assertEqual(partial["rejectedSpans"], len(down))
            self.assertTrue(partial["errorMessage"])
        with self.subTest(case="all rejected"):
            code, headers, body = request(coord, "/v1/traces", export(down, 3), PROTO)
            self.assertIn(code, (502, 503, 504), body)
            self.assertEqual(headers.get("Retry-After"), "1")
            self.assertEqual(headers.get_content_type(), PROTO, body)
            status = Status.FromString(body)
            self.assertIn(status.code, (4, 14))
            self.assertTrue(status.message)


if __name__ == "__main__":
    unittest.main()
