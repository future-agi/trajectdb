"""Mock-server unit tests for Python SDK idempotency 409 retries, AmbiguousWriteError,
Retry-After HTTP-date parsing/capping, BatchSpanProcessor failure observability & close,
and trace_agent / trace_tool behavior on sync and async functions."""

from __future__ import annotations

import asyncio
import datetime
import email.utils
import http.server
import inspect
import json
import socket
import threading
import time
import unittest
from typing import Any, Dict, List, Tuple

from trajectdb import (
    AmbiguousWriteError,
    BatchSpanProcessor,
    TrajectClient,
    TrajectHttpError,
    _current_span_id,
    _current_step,
    _current_trace_id,
    parse_retry_after,
)


class _ThreadingHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def _start_mock_server(handler_cls):
    server = _ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
    thread.start()
    return server, thread, f"http://127.0.0.1:{server.server_port}"


def _stop_mock_server(server, thread):
    server.shutdown()
    server.server_close()
    thread.join(timeout=2.0)


def _start_recording_server():
    recorded: List[Dict[str, Any]] = []
    lock = threading.Lock()

    class RecordingHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            payload = json.loads(raw.decode("utf-8"))
            with lock:
                if self.path.startswith("/api/v1/spans/batch"):
                    recorded.extend(payload.get("spans", []))
                elif self.path.startswith("/api/v1/spans"):
                    recorded.append(payload)
            body = b'{"accepted":1}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv, thr, url = _start_mock_server(RecordingHandler)
    return srv, thr, url, recorded, lock


class RetryAndBatchSafetyTests(unittest.TestCase):
    def test_slow_first_attempt_then_409_then_replay_commits_once(self):
        state: Dict[str, Any] = {
            "lock": threading.Lock(),
            "keys": [],
            "commits": 0,
            "inflight": {},
            "done": {},
        }

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(length)
                key = self.headers.get("Idempotency-Key")
                with state["lock"]:
                    state["keys"].append(key)
                    attempt_num = len(state["keys"])
                    if key in state["done"]:
                        resp_body = state["done"][key]
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("X-Idempotency-Replayed", "true")
                        self.send_header("Content-Length", str(len(resp_body)))
                        self.end_headers()
                        self.wfile.write(resp_body)
                        return
                    if key in state["inflight"]:
                        body = b'{"error":"write already in flight"}'
                        self.send_response(409)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Retry-After", "0.05")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                        return
                    state["inflight"][key] = True

                # First attempt: slow commit so client times out while server is still committing
                assert attempt_num == 1
                time.sleep(0.28)
                with state["lock"]:
                    state["commits"] += 1
                    resp_body = json.dumps({"accepted": 1, "commits": state["commits"]}).encode("utf-8")
                    state["done"][key] = resp_body
                    state["inflight"].pop(key, None)
                try:
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(resp_body)))
                    self.end_headers()
                    self.wfile.write(resp_body)
                except OSError:
                    pass

        srv, thr, url = _start_mock_server(Handler)
        client = TrajectClient(
            url,
            timeout=0.15,
            max_retries=5,
            backoff_base_secs=0.05,
            backoff_max_secs=0.2,
        )
        try:
            res = client.ingest_span({"trace_id": "a" * 32, "span_id": "b" * 16, "name": "slow_op"})
        finally:
            client.close()
            _stop_mock_server(srv, thr)

        self.assertEqual(res["accepted"], 1)
        self.assertEqual(state["commits"], 1, "write must commit exactly once")
        self.assertGreaterEqual(len(state["keys"]), 3, f"expected timeout -> 409 -> replay, got {state['keys']}")
        self.assertTrue(all(k and k == state["keys"][0] for k in state["keys"]))

    def test_exhausted_409_raises_ambiguous_write_error(self):
        seen_keys: List[str] = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(length)
                seen_keys.append(self.headers.get("Idempotency-Key") or "")
                body = b'{"error":"still in flight"}'
                self.send_response(409)
                self.send_header("Content-Type", "application/json")
                self.send_header("Retry-After", "0.02")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv, thr, url = _start_mock_server(Handler)
        client = TrajectClient(url, timeout=2.0, max_retries=2, backoff_base_secs=0.02, backoff_max_secs=0.1)
        try:
            with self.assertRaises(AmbiguousWriteError) as ctx:
                client.ingest_span({"trace_id": "c" * 32, "span_id": "d" * 16, "name": "stuck"})
        finally:
            client.close()
            _stop_mock_server(srv, thr)

        err = ctx.exception
        self.assertEqual(len(seen_keys), 3)
        self.assertTrue(seen_keys[0])
        self.assertEqual(set(seen_keys), {seen_keys[0]})
        self.assertEqual(err.idempotency_key, seen_keys[0])
        self.assertEqual(err.status, 409)
        self.assertEqual(err.path, "/api/v1/spans")

    def test_plain_409_without_retry_after_is_not_retried(self):
        calls = 0

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                nonlocal calls
                calls += 1
                length = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(length)
                body = b'{"error":"branch already exists"}'
                self.send_response(409)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv, thr, url = _start_mock_server(Handler)
        client = TrajectClient(url, timeout=2.0, max_retries=3, backoff_base_secs=0.01)
        try:
            with self.assertRaises(TrajectHttpError) as ctx:
                client.create_branch("dup-branch")
        finally:
            client.close()
            _stop_mock_server(srv, thr)

        self.assertEqual(ctx.exception.status, 409)
        self.assertEqual(calls, 1, "domain 409 without Retry-After must not be retried")

    def test_sent_timeout_exhausted_raises_ambiguous_write_error(self):
        seen_keys: List[str] = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(length)
                seen_keys.append(self.headers.get("Idempotency-Key") or "")
                time.sleep(0.3)

        srv, thr, url = _start_mock_server(Handler)
        client = TrajectClient(url, timeout=0.06, max_retries=1, backoff_base_secs=0.01)
        try:
            with self.assertRaises(AmbiguousWriteError) as ctx:
                client.ingest_span({"trace_id": "e" * 32, "span_id": "f" * 16, "name": "lost"})
        finally:
            client.close()
            _stop_mock_server(srv, thr)

        self.assertEqual(len(seen_keys), 2)
        self.assertEqual(ctx.exception.idempotency_key, seen_keys[0])
        self.assertIsNone(ctx.exception.status)
        self.assertIsNotNone(ctx.exception.cause)

    def test_presend_connection_refused_is_not_ambiguous(self):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            unused_port = sock.getsockname()[1]
        client = TrajectClient(f"http://127.0.0.1:{unused_port}", timeout=0.5, max_retries=0)
        try:
            with self.assertRaises(OSError) as ctx:
                client.ingest_span({"trace_id": "1" * 32, "span_id": "2" * 16, "name": "refused"})
            self.assertNotIsInstance(ctx.exception, AmbiguousWriteError)
        finally:
            client.close()

    def test_non_allowlisted_post_is_not_auto_retried(self):
        calls = 0

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                nonlocal calls
                calls += 1
                length = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(length)
                body = b'{"error":"temporary"}'
                self.send_response(503)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv, thr, url = _start_mock_server(Handler)
        client = TrajectClient(url, timeout=1.0, max_retries=3, backoff_base_secs=0.01)
        try:
            with self.assertRaises(TrajectHttpError) as ctx:
                client._req("POST", "/api/v1/custom/unlisted-side-effect", {"x": 1})
        finally:
            client.close()
            _stop_mock_server(srv, thr)

        self.assertEqual(ctx.exception.status, 503)
        self.assertEqual(calls, 1, "non-allowlisted POST without Idempotency-Key must not auto-retry")

    def test_http_date_retry_after_parsing_and_cap(self):
        now = 1_700_000_000.0
        future_5s = email.utils.format_datetime(
            datetime.datetime.fromtimestamp(now + 5.0, tz=datetime.timezone.utc), usegmt=True
        )
        future_1h = email.utils.format_datetime(
            datetime.datetime.fromtimestamp(now + 3600.0, tz=datetime.timezone.utc), usegmt=True
        )
        past_10s = email.utils.format_datetime(
            datetime.datetime.fromtimestamp(now - 10.0, tz=datetime.timezone.utc), usegmt=True
        )

        self.assertAlmostEqual(parse_retry_after("1.5", 10.0, now=now), 1.5, places=3)
        self.assertEqual(parse_retry_after("999", 10.0, now=now), 10.0)
        self.assertAlmostEqual(parse_retry_after(future_5s, 10.0, now=now), 5.0, places=2)
        self.assertEqual(parse_retry_after(future_1h, 10.0, now=now), 10.0)
        self.assertEqual(parse_retry_after(past_10s, 10.0, now=now), 0.0)
        self.assertIsNone(parse_retry_after("-5", 10.0, now=now))
        self.assertIsNone(parse_retry_after("not-a-date", 10.0, now=now))

        # End-to-end against server returning a far-future HTTP-date Retry-After: must cap to backoff_max_secs!
        attempts = 0

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                nonlocal attempts
                attempts += 1
                length = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(length)
                if attempts == 1:
                    far_future = email.utils.format_datetime(
                        datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=1),
                        usegmt=True,
                    )
                    body = b'{"error":"rate limited"}'
                    self.send_response(429)
                    self.send_header("Retry-After", far_future)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                body = b'{"accepted":1}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv, thr, url = _start_mock_server(Handler)
        client = TrajectClient(url, timeout=2.0, max_retries=2, backoff_base_secs=0.01, backoff_max_secs=0.08)
        t0 = time.monotonic()
        try:
            res = client.ingest_span({"trace_id": "3" * 32, "span_id": "4" * 16, "name": "cap_test"})
        finally:
            client.close()
            _stop_mock_server(srv, thr)
        elapsed = time.monotonic() - t0
        self.assertEqual(res["accepted"], 1)
        self.assertEqual(attempts, 2)
        self.assertGreaterEqual(elapsed, 0.05)
        self.assertLess(elapsed, 1.0, f"HTTP-date Retry-After was not capped: {elapsed:.2f}s")

    def test_batch_export_failure_counter_and_callbacks_and_queue_forwarding(self):
        export_errors: List[Tuple[List[Dict[str, Any]], Exception]] = []
        dropped: List[Dict[str, Any]] = []

        class FailingHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(length)
                body = b'{"error":"internal failure"}'
                self.send_response(500)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv, thr, url = _start_mock_server(FailingHandler)
        client = TrajectClient(
            url,
            timeout=1.0,
            max_retries=0,
            batch_export=True,
            batch_size=10,
            batch_flush_secs=60.0,
            max_queue_size=2,
            on_drop=lambda sp: dropped.append(sp),
            on_export_error=lambda batch, exc: export_errors.append((batch, exc)),
        )
        try:
            bp = client.batch_processor
            self.assertIsNotNone(bp)
            assert bp is not None
            self.assertTrue(bp.enqueue({"trace_id": "a" * 32, "span_id": "1" * 16, "name": "s1"}))
            self.assertTrue(bp.enqueue({"trace_id": "a" * 32, "span_id": "2" * 16, "name": "s2"}))
            # Queue max_queue_size=2 forwarded from TrajectClient -> 3rd enqueue drops & invokes on_drop!
            self.assertFalse(bp.enqueue({"trace_id": "a" * 32, "span_id": "3" * 16, "name": "s3"}))
            self.assertEqual(bp.dropped_spans, 1)
            self.assertEqual(len(dropped), 1)
            self.assertEqual(dropped[0]["name"], "s3")

            bp.flush(timeout=5.0)
            self.assertEqual(bp.failed_spans, 2)
            self.assertEqual(bp.dropped_spans, 1)
            self.assertEqual(bp.exported_spans, 0)
            self.assertEqual(len(export_errors), 1)
            self.assertEqual(len(export_errors[0][0]), 2)
            self.assertIsInstance(export_errors[0][1], TrajectHttpError)
        finally:
            client.close(timeout=2.0)
            _stop_mock_server(srv, thr)

        # Counters remain inspectable on client after close
        self.assertEqual(client.failed_spans, 2)
        self.assertEqual(client.dropped_spans, 1)

    def test_batch_close_terminates_thread_against_slow_server(self):
        unblock = threading.Event()
        request_arrived = threading.Event()
        export_errors: List[Tuple[List[Dict[str, Any]], Exception]] = []

        class SlowHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(length)
                request_arrived.set()
                unblock.wait(timeout=15.0)

        srv, thr, url = _start_mock_server(SlowHandler)
        client = TrajectClient(
            url,
            timeout=15.0,
            max_retries=3,
            batch_export=True,
            batch_size=4,
            batch_flush_secs=0.05,
            on_export_error=lambda batch, exc: export_errors.append((batch, exc)),
        )
        bp = client.batch_processor
        assert bp is not None
        try:
            self.assertTrue(bp.enqueue({"trace_id": "b" * 32, "span_id": "5" * 16, "name": "hang"}))
            self.assertTrue(request_arrived.wait(timeout=2.0), "batch exporter never started request")

            t0 = time.monotonic()
            bp.close(timeout=0.25)
            elapsed = time.monotonic() - t0

            self.assertFalse(bp._thread.is_alive(), "BatchSpanProcessor thread must not outlive close()")
            self.assertLess(elapsed, 1.5, f"close() took too long: {elapsed:.2f}s")
            self.assertGreaterEqual(bp.failed_spans, 1)
            self.assertGreaterEqual(len(export_errors), 1)
            # Enqueue after close must return False and increment dropped_spans
            self.assertFalse(bp.enqueue({"trace_id": "b" * 32, "span_id": "6" * 16, "name": "after_close"}))
            self.assertEqual(bp.dropped_spans, 1)
        finally:
            unblock.set()
            client.close(timeout=0.5)
            _stop_mock_server(srv, thr)

    def test_span_context_manager_observes_sync_export_failure_without_masking(self):
        errors: List[Tuple[List[Dict[str, Any]], Exception]] = []
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            unused_port = sock.getsockname()[1]
        client = TrajectClient(
            f"http://127.0.0.1:{unused_port}",
            timeout=0.2,
            max_retries=0,
            on_export_error=lambda batch, exc: errors.append((batch, exc)),
        )
        try:
            with self.assertRaisesRegex(ValueError, "user_exc"):
                with client.span("failing_user_op"):
                    raise ValueError("user_exc")
            self.assertEqual(client.failed_spans, 1)
            self.assertEqual(len(errors), 1)
            self.assertEqual(errors[0][0][0]["name"], "failing_user_op")
        finally:
            client.close()

    def test_batch_span_input_messages_not_mutated_by_later_appends(self):
        srv, thr, url, recorded, _ = _start_recording_server()
        client = TrajectClient(
            url,
            timeout=2.0,
            max_retries=0,
            batch_export=True,
            batch_flush_secs=60.0,
        )
        try:
            msgs: List[Dict[str, Any]] = [
                {"role": "system", "content": "sys"},
                {"role": "user", "content": "hi"},
            ]
            with client.span("chat_1", kind="LLM", input_messages=msgs):
                pass
            msgs.append({"role": "assistant", "content": "calling tool"})
            msgs.append({"role": "tool", "content": "tool result"})
            with client.span("chat_2", kind="LLM", input_messages=msgs):
                pass
            assert client.batch_processor is not None
            client.batch_processor.flush(5.0)
        finally:
            client.close(timeout=2.0)
            _stop_mock_server(srv, thr)

        by_name = {s["name"]: s for s in recorded}
        self.assertEqual(len(by_name["chat_1"]["input_messages"]), 2)
        self.assertEqual(
            [m["role"] for m in by_name["chat_1"]["input_messages"]],
            ["system", "user"],
        )
        self.assertEqual(len(by_name["chat_2"]["input_messages"]), 4)
        self.assertEqual(
            [m["role"] for m in by_name["chat_2"]["input_messages"]],
            ["system", "user", "assistant", "tool"],
        )

    def test_batch_span_nested_input_message_edits_after_exit(self):
        srv, thr, url, recorded, _ = _start_recording_server()
        client = TrajectClient(
            url,
            timeout=2.0,
            max_retries=0,
            batch_export=True,
            batch_flush_secs=60.0,
        )
        try:
            msgs: List[Dict[str, Any]] = [
                {
                    "role": "user",
                    "content": "original content",
                    "parts": [{"type": "text", "content": "original part"}],
                }
            ]
            with client.span("nested_edit", kind="LLM", input_messages=msgs):
                pass
            msgs[0]["content"] = "x"
            msgs[0]["parts"][0]["content"] = "x"
            assert client.batch_processor is not None
            client.batch_processor.flush(5.0)
        finally:
            client.close(timeout=2.0)
            _stop_mock_server(srv, thr)

        self.assertEqual(len(recorded), 1)
        sent_msg = recorded[0]["input_messages"][0]
        self.assertEqual(sent_msg["content"], "original content")
        self.assertEqual(sent_msg["parts"][0]["content"], "original part")

    def test_span_input_messages_append_inside_block_sync_and_batch(self):
        for batch_export in (False, True):
            with self.subTest(batch_export=batch_export):
                srv, thr, url, recorded, _ = _start_recording_server()
                client = TrajectClient(
                    url,
                    timeout=2.0,
                    max_retries=0,
                    batch_export=batch_export,
                    batch_flush_secs=60.0,
                )
                try:
                    msgs: List[Dict[str, Any]] = [{"role": "user", "content": "first"}]
                    with client.span("append_inside", kind="LLM", input_messages=msgs):
                        msgs.append({"role": "assistant", "content": "second"})
                    if client.batch_processor is not None:
                        client.batch_processor.flush(5.0)
                finally:
                    client.close(timeout=2.0)
                    _stop_mock_server(srv, thr)

                self.assertEqual(len(recorded), 1)
                self.assertEqual(recorded[0]["input_messages"], [{"role": "user", "content": "first"}])

    def test_batch_span_values_assigned_through_sp_not_mutated_after_exit(self):
        srv, thr, url, recorded, _ = _start_recording_server()
        client = TrajectClient(
            url,
            timeout=2.0,
            max_retries=0,
            batch_export=True,
            batch_flush_secs=60.0,
        )
        try:
            msgs: List[Dict[str, Any]] = [{"role": "user", "content": "m1"}]
            tags: List[str] = ["t1"]
            with client.span("via_sp", kind="LLM") as sp:
                sp["input_messages"] = msgs
                sp["attributes"] = {"tags": tags}
            msgs.append({"role": "assistant", "content": "m2"})
            tags.append("t2")
            assert client.batch_processor is not None
            client.batch_processor.flush(5.0)
        finally:
            client.close(timeout=2.0)
            _stop_mock_server(srv, thr)

        self.assertEqual(len(recorded), 1)
        self.assertEqual(recorded[0]["input_messages"], [{"role": "user", "content": "m1"}])
        self.assertEqual(recorded[0]["attributes"], {"tags": ["t1"]})

    def test_batch_enqueue_reused_dict_preserves_each_snapshot(self):
        srv, thr, url, recorded, _ = _start_recording_server()
        client = TrajectClient(
            url,
            timeout=2.0,
            max_retries=0,
            batch_export=True,
            batch_flush_secs=60.0,
        )
        try:
            bp = client.batch_processor
            assert bp is not None
            d: Dict[str, Any] = {
                "trace_id": "a" * 32,
                "span_id": "1" * 16,
                "name": "reused",
                "attributes": {"step": 0},
            }
            for step in (0, 1, 2):
                d["attributes"]["step"] = step
                self.assertTrue(bp.enqueue(d))
            bp.flush(5.0)
        finally:
            client.close(timeout=2.0)
            _stop_mock_server(srv, thr)

        self.assertEqual([s["attributes"]["step"] for s in recorded], [0, 1, 2])

    def test_batch_span_dict_subclass_failing_deepcopy_is_snapshotted(self):
        class NoDeepCopyDict(dict):
            def __deepcopy__(self, memo):
                raise TypeError("deepcopy not supported")

        srv, thr, url, recorded, _ = _start_recording_server()
        client = TrajectClient(
            url,
            timeout=2.0,
            max_retries=0,
            batch_export=True,
            batch_flush_secs=60.0,
        )
        try:
            msg = NoDeepCopyDict(role="user", content="orig_subclass")
            with client.span("subclass_msg", kind="LLM", input_messages=[msg]):
                pass
            msg["content"] = "mutated_after_exit"
            assert client.batch_processor is not None
            client.batch_processor.flush(5.0)
        finally:
            client.close(timeout=2.0)
            _stop_mock_server(srv, thr)

        self.assertEqual(len(recorded), 1)
        self.assertEqual(recorded[0]["input_messages"][0]["content"], "orig_subclass")

    def test_span_snapshot_preserves_json_equivalence_sync_and_batch(self):
        sample = ({7: "seven"}, 1.25, True, None)
        expected = json.loads(json.dumps(sample))
        for batch_export in (False, True):
            with self.subTest(batch_export=batch_export):
                srv, thr, url, recorded, _ = _start_recording_server()
                client = TrajectClient(
                    url,
                    timeout=2.0,
                    max_retries=0,
                    batch_export=batch_export,
                    batch_flush_secs=60.0,
                )
                try:
                    with client.span(
                        "json_equiv",
                        kind="LLM",
                        input_messages=[{"role": "user", "content": "hi", "extra": sample}],
                        attributes={"sample": sample},
                    ):
                        pass
                    if client.batch_processor is not None:
                        client.batch_processor.flush(5.0)
                finally:
                    client.close(timeout=2.0)
                    _stop_mock_server(srv, thr)

                self.assertEqual(len(recorded), 1)
                self.assertEqual(recorded[0]["input_messages"][0]["extra"], expected)
                self.assertEqual(recorded[0]["attributes"]["sample"], expected)

    def test_span_snapshot_non_json_and_cyclic_never_raise_sync_and_batch(self):
        cyclic: List[Any] = []
        cyclic.append(cyclic)
        cyclic.append(cyclic)
        cases: List[Tuple[str, Any]] = [
            ("lock", [{"role": "user", "lock": threading.Lock()}]),
            ("cyclic", cyclic),
        ]
        for batch_export in (False, True):
            for label, payload in cases:
                with self.subTest(batch_export=batch_export, case=label):
                    srv, thr, url, _, _ = _start_recording_server()
                    client = TrajectClient(
                        url,
                        timeout=2.0,
                        max_retries=0,
                        batch_export=batch_export,
                        batch_flush_secs=60.0,
                    )
                    try:
                        with client.span(f"bad_{label}", kind="LLM", input_messages=payload):
                            pass
                        if client.batch_processor is not None:
                            client.batch_processor.flush(5.0)
                        self.assertEqual(client.failed_spans, 1)
                        self.assertIsNone(_current_trace_id.get())
                    finally:
                        client.close(timeout=2.0)
                        _stop_mock_server(srv, thr)

    def test_span_interrupted_copy_propagates_and_resets_context(self):
        class InterruptDict(dict):
            def items(self):
                raise KeyboardInterrupt("interrupted copy")

        srv, thr, url, _, _ = _start_recording_server()
        client = TrajectClient(url, timeout=2.0, max_retries=0, batch_export=False)
        prev_step = _current_step.get()
        try:
            bad = InterruptDict({"role": "user", "content": "hi"})
            entered = False
            with self.assertRaises(KeyboardInterrupt):
                with client.span("interrupted", kind="LLM", input_messages=[bad]):
                    entered = True
            self.assertFalse(entered)
            self.assertIsNone(_current_trace_id.get())
            self.assertIsNone(_current_span_id.get())
            self.assertEqual(_current_step.get(), prev_step)
        finally:
            client.close(timeout=2.0)
            _stop_mock_server(srv, thr)

    def test_batch_enqueue_racing_with_close_during_snapshot_is_counted_as_dropped(self):
        in_snapshot = threading.Event()
        allow_finish = threading.Event()
        drops: List[Dict[str, Any]] = []

        class BlockingDict(dict):
            def items(self):
                in_snapshot.set()
                allow_finish.wait(timeout=5.0)
                return super().items()

        srv, thr, url, recorded, _ = _start_recording_server()
        client = TrajectClient(
            url,
            timeout=2.0,
            max_retries=0,
            batch_export=True,
            batch_flush_secs=60.0,
            on_drop=lambda span: drops.append(span),
        )
        bp = client.batch_processor
        assert bp is not None
        payload = BlockingDict({"k": "v"})
        span_ref: List[Dict[str, Any]] = []
        worker_errors: List[BaseException] = []

        def run_span():
            try:
                with client.span("ending_during_close", kind="LLM") as sp:
                    sp["payload"] = payload
                    span_ref.append(sp)
            except BaseException as exc:
                worker_errors.append(exc)

        worker = threading.Thread(target=run_span)
        try:
            worker.start()
            self.assertTrue(in_snapshot.wait(timeout=5.0), "enqueue did not reach _snapshot")
            client.close(timeout=2.0)
            self.assertFalse(bp._thread.is_alive())
            allow_finish.set()
            worker.join(timeout=5.0)
            self.assertFalse(worker.is_alive())
            self.assertEqual(worker_errors, [])
            self.assertEqual(bp._queue.qsize(), 0)
            self.assertEqual(len(recorded), 0)
            self.assertEqual(bp.exported_spans, 0)
            self.assertEqual(bp.failed_spans, 0)
            self.assertEqual(bp.dropped_spans, 1)
            self.assertEqual(client.dropped_spans, 1)
            self.assertEqual(len(drops), 1)
            self.assertIs(drops[0], span_ref[0])
            self.assertIs(drops[0]["payload"], payload)
        finally:
            allow_finish.set()
            worker.join(timeout=2.0)
            client.close(timeout=2.0)
            _stop_mock_server(srv, thr)

    def test_batch_concurrent_enqueues_and_close_never_lose_spans_uncounted(self):
        srv, thr, url, recorded, _ = _start_recording_server()
        drops: List[Dict[str, Any]] = []
        drops_lock = threading.Lock()

        def record_drop(span: Dict[str, Any]) -> None:
            with drops_lock:
                drops.append(span)

        client = TrajectClient(
            url,
            timeout=2.0,
            max_retries=0,
            batch_export=True,
            batch_size=8,
            batch_flush_secs=0.05,
            max_queue_size=1000,
            on_drop=record_drop,
        )
        bp = client.batch_processor
        assert bp is not None

        num_workers = 8
        spans_per_worker = 25
        total_spans = num_workers * spans_per_worker
        started = threading.Barrier(num_workers + 1)
        worker_errors: List[BaseException] = []

        def worker_fn(worker_id: int) -> None:
            try:
                started.wait(timeout=5.0)
                for idx in range(spans_per_worker):
                    with client.span(
                        f"w{worker_id}_{idx}",
                        kind="LLM",
                        input_messages=[{"role": "user", "content": f"m-{worker_id}-{idx}"}],
                        attributes={"nested": {"worker": worker_id, "idx": idx}},
                    ) as sp:
                        sp["output_text"] = f"out-{worker_id}-{idx}"
            except BaseException as exc:
                worker_errors.append(exc)

        workers = [threading.Thread(target=worker_fn, args=(i,)) for i in range(num_workers)]
        try:
            for w in workers:
                w.start()
            started.wait(timeout=5.0)
            time.sleep(0.005)
            client.close(timeout=5.0)
            for w in workers:
                w.join(timeout=10.0)
                self.assertFalse(w.is_alive())
            self.assertEqual(worker_errors, [])
            self.assertFalse(bp._thread.is_alive())
            self.assertEqual(bp._queue.qsize(), 0)
            self.assertEqual(len(drops), bp.dropped_spans)
            self.assertGreaterEqual(len(recorded), bp.exported_spans)
            self.assertEqual(client.dropped_spans, bp.dropped_spans)
            self.assertEqual(
                client.failed_spans, client._sync_failed_spans + bp.failed_spans
            )
            self.assertEqual(
                len(recorded) + client.failed_spans + client.dropped_spans,
                total_spans,
            )
        finally:
            client.close(timeout=2.0)
            _stop_mock_server(srv, thr)

    def test_span_exiting_after_batch_client_close_is_sent_synchronously(self):
        srv, thr, url, recorded, _ = _start_recording_server()
        drops: List[Dict[str, Any]] = []
        client = TrajectClient(
            url,
            timeout=2.0,
            max_retries=0,
            batch_export=True,
            batch_flush_secs=60.0,
            on_drop=lambda span: drops.append(span),
        )
        try:
            with client.span("outlives_close", kind="LLM"):
                client.close(timeout=2.0)
            self.assertEqual(len(recorded), 1)
            self.assertEqual(recorded[0]["name"], "outlives_close")
            self.assertEqual(client.dropped_spans, 0)
            self.assertEqual(client.failed_spans, 0)
            self.assertEqual(len(drops), 0)
        finally:
            client.close(timeout=2.0)
            _stop_mock_server(srv, thr)

    def test_span_docstring_and_output_or_prompt_replacement_sync_and_batch(self):
        doc = TrajectClient.span.__doc__ or ""
        self.assertIn("input_messages", doc)
        self.assertIn("output_text", doc)
        self.assertIn('sp["input_messages"]', doc)

        for batch_export in (False, True):
            with self.subTest(batch_export=batch_export):
                srv, thr, url, recorded, _ = _start_recording_server()
                client = TrajectClient(
                    url,
                    timeout=2.0,
                    max_retries=0,
                    batch_export=batch_export,
                    batch_flush_secs=60.0,
                )
                try:
                    msgs: List[Dict[str, Any]] = [{"role": "user", "content": "initial"}]
                    with client.span("replace_and_answer", kind="LLM", input_messages=msgs) as sp:
                        msgs.append({"role": "assistant", "content": "ignored_append"})
                        sp["output_text"] = "final answer"
                        sp["input_messages"] = [
                            {"role": "user", "content": "initial"},
                            {"role": "user", "content": "updated"},
                        ]
                    if client.batch_processor is not None:
                        client.batch_processor.flush(5.0)
                finally:
                    client.close(timeout=2.0)
                    _stop_mock_server(srv, thr)

                self.assertEqual(len(recorded), 1)
                self.assertEqual(recorded[0]["output_text"], "final answer")
                self.assertEqual(
                    recorded[0]["input_messages"],
                    [
                        {"role": "user", "content": "initial"},
                        {"role": "user", "content": "updated"},
                    ],
                )


    def test_guarded_delete_no_retry_on_connection_close_after_send(self):
        cases = [
            ("rollup_no_tenant", lambda c: c.drop_rollup_view("r")),
            ("rollup_blank_tenant", lambda c: c.drop_rollup_view("r", tenant_id="   ")),
            ("external_no_tenant", lambda c: c.drop_external_table("e")),
            ("external_with_tenant", lambda c: c.drop_external_table("e", tenant_id="acme")),
        ]
        for label, invoke in cases:
            with self.subTest(case=label):
                calls = 0

                class Handler(http.server.BaseHTTPRequestHandler):
                    protocol_version = "HTTP/1.1"

                    def log_message(self, *args):
                        pass

                    def do_GET(self):
                        body = b'{"status":"ok"}'
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)

                    def do_DELETE(self):
                        nonlocal calls
                        calls += 1
                        self.close_connection = True

                srv, thr, url = _start_mock_server(Handler)
                client = TrajectClient(url, timeout=1.0, max_retries=3, backoff_base_secs=0.01)
                try:
                    # Also verify a pooled keep-alive connection fails closed without retry.
                    if label == "rollup_no_tenant":
                        self.assertEqual(client.health()["status"], "ok")
                    with self.assertRaises(Exception):
                        invoke(client)
                finally:
                    client.close()
                    _stop_mock_server(srv, thr)

                self.assertEqual(
                    calls,
                    1,
                    f"{label}: connection closed after DELETE must send exactly 1 request",
                )

    def test_guarded_delete_no_retry_on_post_send_timeout(self):
        cases = [
            ("rollup_no_tenant", lambda c: c.drop_rollup_view("r")),
            ("external_table", lambda c: c.drop_external_table("e")),
        ]
        for label, invoke in cases:
            with self.subTest(case=label):
                calls = 0

                class Handler(http.server.BaseHTTPRequestHandler):
                    def log_message(self, *args):
                        pass

                    def do_DELETE(self):
                        nonlocal calls
                        calls += 1
                        time.sleep(0.25)

                srv, thr, url = _start_mock_server(Handler)
                client = TrajectClient(url, timeout=0.05, max_retries=3, backoff_base_secs=0.01)
                try:
                    with self.assertRaises((TimeoutError, socket.timeout, OSError)):
                        invoke(client)
                finally:
                    client.close()
                    _stop_mock_server(srv, thr)

                self.assertEqual(calls, 1, f"{label}: post-send timeout must not retry")

    def test_guarded_delete_retries_only_on_429_or_503_with_retry_after(self):
        retry_cases = [
            ("rollup_503_retry_after", 503, lambda c: c.drop_rollup_view("r")),
            ("rollup_429_retry_after", 429, lambda c: c.drop_rollup_view("r")),
            ("external_503_retry_after", 503, lambda c: c.drop_external_table("e")),
            (
                "external_with_tenant_503_retry_after",
                503,
                lambda c: c.drop_external_table("e", tenant_id="acme"),
            ),
            ("external_429_retry_after", 429, lambda c: c.drop_external_table("e")),
        ]
        for label, first_status, invoke in retry_cases:
            with self.subTest(case=label):
                calls = 0

                class Handler(http.server.BaseHTTPRequestHandler):
                    def log_message(self, *args):
                        pass

                    def do_DELETE(self):
                        nonlocal calls
                        calls += 1
                        if calls == 1:
                            body = b'{"error":"busy"}'
                            self.send_response(first_status)
                            self.send_header("Content-Type", "application/json")
                            self.send_header("Retry-After", "0")
                            self.send_header("Content-Length", str(len(body)))
                            self.end_headers()
                            self.wfile.write(body)
                            return
                        body = b'{"status":"ok","dropped":true}'
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)

                srv, thr, url = _start_mock_server(Handler)
                client = TrajectClient(url, timeout=1.0, max_retries=3, backoff_base_secs=0.01)
                try:
                    res = invoke(client)
                finally:
                    client.close()
                    _stop_mock_server(srv, thr)

                self.assertTrue(res.get("dropped"), f"{label}: expected drop success, got {res}")
                self.assertEqual(calls, 2, f"{label}: expected 2 requests")

        # 503 with Retry-After followed by connection close stops at 2 requests.
        calls_then_close = 0

        class RetryThenCloseHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_DELETE(self):
                nonlocal calls_then_close
                calls_then_close += 1
                if calls_then_close == 1:
                    body = b'{"error":"busy"}'
                    self.send_response(503)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Retry-After", "0")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.close_connection = True

        srv, thr, url = _start_mock_server(RetryThenCloseHandler)
        client = TrajectClient(url, timeout=1.0, max_retries=3, backoff_base_secs=0.01)
        try:
            with self.assertRaises(Exception):
                client.drop_rollup_view("r")
        finally:
            client.close()
            _stop_mock_server(srv, thr)
        self.assertEqual(calls_then_close, 2)

        no_retry_cases = [
            ("rollup_503_no_header", 503, None, lambda c: c.drop_rollup_view("r")),
            ("rollup_503_blank_header", 503, "   ", lambda c: c.drop_rollup_view("r")),
            ("rollup_429_no_header", 429, None, lambda c: c.drop_rollup_view("r")),
            ("rollup_500_with_header", 500, "0", lambda c: c.drop_rollup_view("r")),
            ("rollup_502_with_header", 502, "0", lambda c: c.drop_rollup_view("r")),
            ("rollup_504_with_header", 504, "0", lambda c: c.drop_rollup_view("r")),
            ("external_503_no_header", 503, None, lambda c: c.drop_external_table("e")),
            ("external_429_no_header", 429, None, lambda c: c.drop_external_table("e")),
            ("external_502_with_header", 502, "0", lambda c: c.drop_external_table("e")),
            ("external_504_with_header", 504, "0", lambda c: c.drop_external_table("e")),
        ]
        for label, status_code, retry_after, invoke in no_retry_cases:
            with self.subTest(case=label):
                calls = 0

                class Handler(http.server.BaseHTTPRequestHandler):
                    def log_message(self, *args):
                        pass

                    def do_DELETE(self):
                        nonlocal calls
                        calls += 1
                        body = b'{"error":"temporary"}'
                        self.send_response(status_code)
                        self.send_header("Content-Type", "application/json")
                        if retry_after is not None:
                            self.send_header("Retry-After", retry_after)
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)

                srv, thr, url = _start_mock_server(Handler)
                client = TrajectClient(url, timeout=1.0, max_retries=3, backoff_base_secs=0.01)
                try:
                    with self.assertRaises(TrajectHttpError) as ctx:
                        invoke(client)
                finally:
                    client.close()
                    _stop_mock_server(srv, thr)

                self.assertEqual(ctx.exception.status, status_code)
                self.assertEqual(calls, 1, f"{label}: must not retry without explicit 429/503 Retry-After")

    def test_explicit_tenant_rollup_drop_and_ordinary_requests_keep_retry_behavior(self):
        cases = [
            ("rollup_with_tenant_close", "close", lambda c: c.drop_rollup_view("r", tenant_id="acme")),
            ("rollup_with_tenant_503", "503_no_hdr", lambda c: c.drop_rollup_view("r", tenant_id="acme")),
            ("other_delete_503", "503_no_hdr", lambda c: c.drop_stream_source("src-1")),
            ("other_delete_close", "close", lambda c: c.drop_stream_source("src-1")),
            ("ordinary_get_503", "503_no_hdr", lambda c: c.health()),
        ]
        for label, mode, invoke in cases:
            with self.subTest(case=label):
                calls = 0

                class Handler(http.server.BaseHTTPRequestHandler):
                    def log_message(self, *args):
                        pass

                    def _handle(self):
                        nonlocal calls
                        calls += 1
                        if calls == 1:
                            if mode == "close":
                                self.close_connection = True
                                return
                            body = b'{"error":"temporary"}'
                            self.send_response(503)
                            self.send_header("Content-Type", "application/json")
                            self.send_header("Content-Length", str(len(body)))
                            self.end_headers()
                            self.wfile.write(body)
                            return
                        body = b'{"status":"ok","dropped":true}'
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)

                    def do_DELETE(self):
                        self._handle()

                    def do_GET(self):
                        self._handle()

                srv, thr, url = _start_mock_server(Handler)
                client = TrajectClient(url, timeout=1.0, max_retries=3, backoff_base_secs=0.01)
                try:
                    res = invoke(client)
                finally:
                    client.close()
                    _stop_mock_server(srv, thr)

                self.assertEqual(res.get("status"), "ok")
                self.assertEqual(calls, 2, f"{label}: expected existing retry behavior (2 requests)")


class _CaptureClient(TrajectClient):
    """Client that keeps exported spans in memory, keyed by span name."""

    def __init__(self):
        super().__init__("http://127.0.0.1:1")
        self.spans: Dict[str, Dict[str, Any]] = {}

    def ingest_span(self, span, **_kwargs):
        self.spans[span["name"]] = dict(span)
        return {"accepted": 1}


class TraceDecoratorTests(unittest.TestCase):
    def setUp(self):
        self.client = _CaptureClient()
        self.addCleanup(self.client.close)

    def assert_child_of(self, child: Dict[str, Any], parent: Dict[str, Any]) -> None:
        self.assertEqual(child["trace_id"], parent["trace_id"])
        self.assertEqual(child["parent_span_id"], parent["span_id"])

    def test_async_agent_and_tool_record_awaited_result_duration_and_parent(self):
        @self.client.trace_tool("lookup")
        async def lookup(q: str, limit: int = 1) -> str:
            await asyncio.sleep(0.02)
            return f"{limit} hit for {q}"

        @self.client.trace_agent("Planner", experiment_id="exp_1")
        async def plan(task: str) -> str:
            return "plan: " + await lookup(task, limit=3)

        self.assertTrue(inspect.iscoroutinefunction(plan))
        self.assertTrue(inspect.iscoroutinefunction(lookup))
        self.assertEqual(plan.__name__, "plan")
        self.assertEqual(asyncio.run(plan("retries")), "plan: 3 hit for retries")

        agent = self.client.spans["invoke_agent Planner"]
        tool = self.client.spans["execute_tool lookup"]
        self.assert_child_of(tool, agent)
        self.assertNotIn("parent_span_id", agent)
        self.assertEqual((agent["status"], tool["status"]), ("OK", "OK"))
        self.assertEqual(agent["experiment_id"], "exp_1")
        self.assertEqual(agent["output_text"], "plan: 3 hit for retries")
        self.assertEqual(tool["tool_result"], "3 hit for retries")
        self.assertEqual(json.loads(tool["tool_args"]), {"args": ["retries"], "kwargs": {"limit": 3}})
        for span in (agent, tool):
            self.assertGreaterEqual(span["end_ns"] - span["start_ns"], 10_000_000)

    def test_async_exception_marks_spans_as_error_and_propagates(self):
        @self.client.trace_tool("broken")
        async def broken() -> None:
            await asyncio.sleep(0)
            raise RuntimeError("tool failed")

        @self.client.trace_agent("Failing")
        async def agent() -> None:
            await broken()

        with self.assertRaisesRegex(RuntimeError, "tool failed"):
            asyncio.run(agent())
        for name in ("execute_tool broken", "invoke_agent Failing"):
            self.assertEqual(self.client.spans[name]["status"], "ERROR")
            self.assertEqual(self.client.spans[name]["status_message"], "tool failed")

    def test_cancelled_task_marks_span_as_error_and_propagates(self):
        async def main() -> None:
            started = asyncio.Event()

            @self.client.trace_agent("Cancelled")
            async def agent() -> None:
                started.set()
                await asyncio.Event().wait()

            task = asyncio.ensure_future(agent())
            await asyncio.wait_for(started.wait(), timeout=5.0)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
            self.assertTrue(task.cancelled())

        asyncio.run(main())
        span = self.client.spans["invoke_agent Cancelled"]
        self.assertEqual(span["status"], "ERROR")
        self.assertEqual(span["status_message"], "CancelledError")
        self.assertNotIn("output_text", span)

    def test_span_context_manager_marks_cancellation_as_error(self):
        with self.assertRaises(asyncio.CancelledError):
            with self.client.span("manual"):
                raise asyncio.CancelledError("shutting down")
        self.assertEqual(self.client.spans["manual"]["status"], "ERROR")
        self.assertEqual(self.client.spans["manual"]["status_message"], "shutting down")

    def test_concurrent_async_agents_keep_separate_traces(self):
        in_flight = 0

        def make_agent(name: str, ready: asyncio.Event):
            @self.client.trace_tool(name)
            async def tool() -> str:
                await asyncio.sleep(0)
                return f"{name} result"

            @self.client.trace_agent(name)
            async def agent() -> str:
                nonlocal in_flight
                in_flight += 1
                if in_flight == 2:
                    ready.set()
                await asyncio.wait_for(ready.wait(), timeout=5.0)
                return await tool()

            return agent

        async def main() -> List[str]:
            ready = asyncio.Event()
            return await asyncio.gather(make_agent("A", ready)(), make_agent("B", ready)())

        self.assertEqual(asyncio.run(main()), ["A result", "B result"])
        agents = [self.client.spans[f"invoke_agent {n}"] for n in "AB"]
        tools = [self.client.spans[f"execute_tool {n}"] for n in "AB"]
        for agent, tool in zip(agents, tools):
            self.assertNotIn("parent_span_id", agent)
            self.assert_child_of(tool, agent)
        self.assertNotEqual(agents[0]["trace_id"], agents[1]["trace_id"])
        self.assertLess(max(a["start_ns"] for a in agents), min(a["end_ns"] for a in agents))

    def test_sync_agent_and_tool_behavior(self):
        @self.client.trace_tool("add")
        def add(a: int, b: int) -> int:
            return a + b

        @self.client.trace_agent("Sync")
        def agent(fail: bool) -> int:
            total = add(1, b=2)
            if fail:
                raise ValueError("agent failed")
            return total

        self.assertFalse(inspect.iscoroutinefunction(agent))
        self.assertEqual(agent(False), 3)
        span, tool = self.client.spans["invoke_agent Sync"], self.client.spans["execute_tool add"]
        self.assert_child_of(tool, span)
        self.assertEqual((span["status"], span["output_text"]), ("OK", "3"))
        self.assertEqual((tool["status"], tool["tool_result"]), ("OK", "3"))
        self.assertEqual(json.loads(tool["tool_args"]), {"args": [1], "kwargs": {"b": 2}})

        with self.assertRaisesRegex(ValueError, "agent failed"):
            agent(True)
        span = self.client.spans["invoke_agent Sync"]
        self.assertEqual((span["status"], span["status_message"]), ("ERROR", "agent failed"))


if __name__ == "__main__":
    unittest.main()
