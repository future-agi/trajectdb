"""Unit tests for Python SDK reliability, concurrency, DLPack, and packaging behavior."""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import gc
import http.server
import importlib.util
import json
import multiprocessing
import os
import pickle
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import tracemalloc
import types
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

SDK_DIR = Path(__file__).resolve().parent
if str(SDK_DIR) not in sys.path:
    sys.path.insert(0, str(SDK_DIR))

import trajectdb  # noqa: E402
import trajectdb_dlpack as dlp  # noqa: E402


def _start_server(handler_cls):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    port = srv.server_address[1]
    thr = threading.Thread(target=srv.serve_forever, daemon=True)
    thr.start()
    return srv, thr, f"http://127.0.0.1:{port}"


def _stop_server(srv, thr):
    srv.shutdown()
    srv.server_close()
    thr.join(timeout=3.0)


def _make_tdbdl1_stream(num_frames: int, *, rank: int = 0, world_size: int = 1, payload_ints: int = 16) -> bytes:
    frames = []
    for i in range(num_frames):
        raw = struct.pack(f"<{payload_ints}q", *[i * 100 + j for j in range(payload_ints)])
        frames.append(
            dlp.encode_dlpack_stream_frame(
                [("tokens", dlp.DLDataType(dlp.KDL_INT, 64, 1), (payload_ints,), raw)],
                epoch=0,
                rank=rank,
                world_size=world_size,
                batch_seq=i,
                flags=dlp.TDBDL1_FLAG_CRC32C,
            )
        )
    return b"".join(frames)


class _TestShmRingWriter:
    """Minimal TDBSHM01 ring producer fixture for deterministic shared-memory tests."""

    def __init__(self, path: str, *, slot_count: int = 16, slot_stride: int = 1024) -> None:
        self.path = path
        self.slot_count = slot_count
        self.slot_stride = slot_stride
        self.write_seq = 0
        total_size = dlp.SHM_RING_HEADER_SIZE + slot_count * slot_stride
        fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_TRUNC, 0o600)
        try:
            os.fchmod(fd, 0o600)
            os.ftruncate(fd, total_size)
            buf = bytearray(dlp.SHM_RING_HEADER_SIZE)
            dlp._RING_GEOM_STRUCT.pack_into(
                buf,
                0,
                dlp.SHM_RING_MAGIC,
                dlp.SHM_RING_VERSION,
                dlp.SHM_RING_HEADER_SIZE,
                slot_count,
                slot_stride,
                dlp.SHM_SLOT_HEADER_SIZE,
                dlp.SHM_RING_FLAG_CRC32C,
            )
            os.pwrite(fd, buf, 0)
        finally:
            os.close(fd)

    def push_int64_batch(
        self,
        values: list[int],
        *,
        name: str = "tokens",
        epoch: int = 0,
        rank: int = 0,
        world_size: int = 1,
    ) -> int:
        seq = self.write_seq
        payload = struct.pack(f"<{len(values)}q", *values)
        payload_off = dlp.SHM_SLOT_HEADER_SIZE
        tensor_off = payload_off + dlp.SHM_BUNDLE_DESC_SIZE
        byte_len = dlp.SHM_BUNDLE_DESC_SIZE + len(payload)
        slot_off = dlp.SHM_RING_HEADER_SIZE + (seq % self.slot_count) * self.slot_stride

        slot_buf = bytearray(payload_off + byte_len)
        name_raw = name.encode("utf-8")[:32].ljust(32, b"\x00")
        shape = [len(values)] + [0] * 7
        strides = [1] + [0] * 7
        dlp._BUNDLE_DESC_STRUCT.pack_into(
            slot_buf,
            payload_off,
            name_raw,
            dlp.KDL_INT,
            64,
            1,
            1,
            tensor_off,
            len(payload),
            0,
            *shape,
            *strides,
        )
        slot_buf[tensor_off : tensor_off + len(payload)] = payload
        dlp._SLOT_HEADER_STRUCT.pack_into(
            slot_buf,
            0,
            dlp.KDL_INT,
            64,
            1,
            1,
            dlp.SLOT_KIND_NAMED_BUNDLE,
            0,
            byte_len,
            seq,
            epoch,
            rank,
            world_size,
            payload_off,
            1,
            0,
            dlp.SHM_RING_FLAG_CRC32C,
            *shape,
            *strides,
        )
        crc = dlp.crc32c(slot_buf)
        struct.pack_into("<I", slot_buf, 12, crc)

        fd = os.open(self.path, os.O_RDWR)
        try:
            os.pwrite(fd, slot_buf, slot_off)
            self.write_seq = seq + 1
            os.pwrite(fd, struct.pack("<Q", self.write_seq), dlp._OFF_WRITE_SEQ)
            os.pwrite(fd, struct.pack("<Q", self.write_seq), dlp._OFF_TOTAL_BATCHES_PUSHED)
        finally:
            os.close(fd)
        return seq

    def close_producer(self) -> None:
        fd = os.open(self.path, os.O_RDWR)
        try:
            os.pwrite(fd, struct.pack("<Q", 1), dlp._OFF_PRODUCER_CLOSED)
        finally:
            os.close(fd)

    def read_seq(self) -> int:
        fd = os.open(self.path, os.O_RDONLY)
        try:
            return struct.unpack("<Q", os.pread(fd, 8, dlp._OFF_READ_SEQ))[0]
        finally:
            os.close(fd)


def _spawn_rlvr_worker(ds, out_queue):
    """Top-level worker helper for cross-process spawn pickling tests."""
    for batch in ds:
        out_queue.put(batch)
    out_queue.put(None)


class PythonSdkHardeningTests(unittest.TestCase):
    def test_non_2xx_redirect_raises_with_location_and_counts_batch_failure(self):
        class RedirectHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                if length:
                    self.rfile.read(length)
                self.send_response(308)
                self.send_header("Location", "https://secure.example.test/api/v1/spans/batch")
                self.send_header("Content-Length", "0")
                self.end_headers()

        srv, thr, url = _start_server(RedirectHandler)
        errors = []
        client = trajectdb.TrajectClient(
            url,
            max_retries=0,
            batch_export=True,
            batch_flush_secs=60.0,
            on_export_error=lambda batch, exc: errors.append((batch, exc)),
        )
        try:
            with self.assertRaises(trajectdb.TrajectHttpError) as ctx:
                client.ingest_span({"trace_id": "a" * 32, "span_id": "1" * 16, "name": "direct"})
            self.assertEqual(ctx.exception.status, 308)
            self.assertIn("https://secure.example.test/api/v1/spans/batch", str(ctx.exception))

            bp = client.batch_processor
            assert bp is not None
            for i in range(5):
                bp.enqueue({"trace_id": "a" * 32, "span_id": f"{i:016x}", "name": f"s{i}"})
            bp.flush(timeout=5.0)
            self.assertEqual(bp.exported_spans, 0)
            self.assertEqual(bp.failed_spans, 5)
            self.assertEqual(len(errors), 1)
            self.assertIsInstance(errors[0][1], trajectdb.TrajectHttpError)
        finally:
            client.close(timeout=2.0)
            _stop_server(srv, thr)

    def test_api_key_whitespace_stripped_and_control_chars_rejected_without_echoing_secret(self):
        seen_auth = []

        class AuthHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                seen_auth.append(self.headers.get("Authorization"))
                body = b'{"status":"ok"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv, thr, url = _start_server(AuthHandler)
        try:
            c = trajectdb.TrajectClient(url, api_key="  TOPSECRETKEY_VALUE\n")
            try:
                self.assertEqual(c.api_key, "TOPSECRETKEY_VALUE")
                self.assertEqual(c.health(), {"status": "ok"})
                self.assertEqual(seen_auth, ["Bearer TOPSECRETKEY_VALUE"])
            finally:
                c.close()

            with self.assertRaises(ValueError) as ctx:
                trajectdb.TrajectClient(url, api_key="TOPSECRETKEY\r\nX-Extra: 1")
            self.assertNotIn("TOPSECRETKEY", str(ctx.exception))
        finally:
            _stop_server(srv, thr)

    def test_batch_wakes_immediately_when_max_batch_size_reached(self):
        received = []
        lock = threading.Lock()

        class FastHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                data = json.loads(self.rfile.read(length).decode("utf-8"))
                with lock:
                    received.extend(data.get("spans", []))
                body = b'{"ingested":1}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv, thr, url = _start_server(FastHandler)
        client = trajectdb.TrajectClient(
            url,
            max_retries=0,
            batch_export=True,
            batch_size=8,
            batch_flush_secs=60.0,
            max_queue_size=32,
        )
        try:
            bp = client.batch_processor
            assert bp is not None
            for i in range(16):
                bp.enqueue({"trace_id": "b" * 32, "span_id": f"{i:016x}", "name": f"b{i}"})
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                with lock:
                    if len(received) >= 16:
                        break
                time.sleep(0.02)
            with lock:
                self.assertEqual(len(received), 16)
            self.assertEqual(bp.dropped_spans, 0)
        finally:
            client.close(timeout=2.0)
            _stop_server(srv, thr)

    def test_batch_retains_pending_batch_during_outage_and_reuses_idempotency_key(self):
        outage = threading.Event()
        outage.set()
        seen_keys = []
        received = []
        lock = threading.Lock()

        class FlakyHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                data = json.loads(self.rfile.read(length).decode("utf-8"))
                key = self.headers.get("Idempotency-Key")
                with lock:
                    seen_keys.append(key)
                if outage.is_set():
                    body = b'{"error":"temporarily unavailable"}'
                    self.send_response(503)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                with lock:
                    received.extend(data.get("spans", []))
                body = b'{"ingested":1}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv, thr, url = _start_server(FlakyHandler)
        client = trajectdb.TrajectClient(
            url,
            max_retries=1,
            backoff_base_secs=0.05,
            backoff_max_secs=0.1,
            batch_export=True,
            batch_size=4,
            batch_flush_secs=0.1,
        )
        try:
            bp = client.batch_processor
            assert bp is not None
            for i in range(4):
                bp.enqueue({"trace_id": "c" * 32, "span_id": f"{i:016x}", "name": f"o{i}"})
            time.sleep(0.35)
            self.assertEqual(bp.failed_spans, 0)
            self.assertEqual(bp.exported_spans, 0)
            self.assertFalse(bp.flush(timeout=2.0))

            outage.clear()
            self.assertTrue(bp.flush(timeout=5.0))
            self.assertEqual(bp.exported_spans, 4)
            self.assertEqual(bp.failed_spans, 0)
            with lock:
                self.assertEqual(len(received), 4)
                self.assertGreaterEqual(len(seen_keys), 2)
                self.assertEqual(len(set(seen_keys)), 1, f"expected stable Idempotency-Key across outage retries, got {seen_keys}")
        finally:
            client.close(timeout=2.0)
            _stop_server(srv, thr)

    def test_flush_does_not_return_early_when_racing_with_finishing_flush(self):
        received = []
        lock = threading.Lock()

        class OkHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                data = json.loads(self.rfile.read(length).decode("utf-8"))
                with lock:
                    received.extend(data.get("spans", []))
                body = b'{"ingested":1}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv, thr, url = _start_server(OkHandler)
        client = trajectdb.TrajectClient(url, max_retries=0, batch_export=False)
        paused_in_empty = threading.Event()
        release_empty = threading.Event()
        hook_armed = threading.Event()

        class PausingProcessor(trajectdb.BatchSpanProcessor):
            def _drain_batch(self):
                batch = super()._drain_batch()
                if not batch and hook_armed.is_set() and not paused_in_empty.is_set():
                    paused_in_empty.set()
                    release_empty.wait(timeout=5.0)
                return batch

        bp = PausingProcessor(client, max_batch_size=8, flush_interval_secs=60.0)
        try:
            hook_armed.set()
            t_a = threading.Thread(target=bp.flush, kwargs={"timeout": 5.0})
            t_a.start()
            self.assertTrue(paused_in_empty.wait(timeout=2.0))

            bp.enqueue({"trace_id": "d" * 32, "span_id": "1" * 16, "name": "late_span"})
            b_done = threading.Event()

            def run_b():
                bp.flush(timeout=5.0)
                b_done.set()

            t_b = threading.Thread(target=run_b)
            t_b.start()
            time.sleep(0.05)
            release_empty.set()
            t_a.join(timeout=5.0)
            t_b.join(timeout=5.0)
            self.assertTrue(b_done.is_set())
            self.assertEqual(bp._queue.qsize(), 0)
            self.assertEqual(bp.exported_spans, 1)
            with lock:
                self.assertEqual(len(received), 1)
        finally:
            release_empty.set()
            bp.close(timeout=2.0)
            client.close(timeout=2.0)
            _stop_server(srv, thr)

    def test_atexit_flushes_batch_on_normal_process_exit_without_close(self):
        received = []
        lock = threading.Lock()

        class RecHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                data = json.loads(self.rfile.read(length).decode("utf-8"))
                with lock:
                    received.extend(data.get("spans", []))
                body = b'{"ingested":1}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv, thr, url = _start_server(RecHandler)
        try:
            code = (
                f"import sys; sys.path.insert(0, {str(SDK_DIR)!r}); import trajectdb; "
                f"c = trajectdb.TrajectClient({url!r}, batch_export=True, batch_flush_secs=60.0); "
                "c.batch_processor.enqueue({'trace_id': 'e'*32, 'span_id': '1'*16, 'name': 'atexit_span'})"
            )
            proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=10)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            with lock:
                self.assertEqual(len(received), 1)
                self.assertEqual(received[0]["name"], "atexit_span")
        finally:
            _stop_server(srv, thr)

    @unittest.skipUnless(hasattr(os, "fork"), "requires POSIX fork")
    def test_fork_child_restarts_batch_exporter_and_exports_spans(self):
        received = []
        lock = threading.Lock()

        class RecHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                data = json.loads(self.rfile.read(length).decode("utf-8"))
                with lock:
                    received.extend(data.get("spans", []))
                body = b'{"ingested":1}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv, thr, url = _start_server(RecHandler)
        try:
            script = f"""
import os, sys
sys.path.insert(0, {str(SDK_DIR)!r})
import trajectdb
client = trajectdb.TrajectClient({url!r}, batch_export=True, batch_flush_secs=60.0)
pid = os.fork()
if pid == 0:
    for i in range(5):
        client.batch_processor.enqueue({{'trace_id': 'f'*32, 'span_id': f'{{i:016x}}', 'name': f'child_{{i}}'}})
    client.batch_processor.flush(timeout=5.0)
    client.close(timeout=2.0)
    os._exit(0)
else:
    _, status = os.waitpid(pid, 0)
    client.close(timeout=2.0)
    sys.exit(os.waitstatus_to_exitcode(status))
"""
            proc = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=15)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            with lock:
                self.assertEqual(len(received), 5)
        finally:
            _stop_server(srv, thr)

    def test_sync_span_bounded_deadline_without_retries_on_hung_server(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", 0))
        sock.listen(5)
        port = sock.getsockname()[1]
        accepted = []
        stop = threading.Event()

        def accept_loop():
            sock.settimeout(0.2)
            while not stop.is_set():
                try:
                    c, _ = sock.accept()
                    accepted.append(c)
                except socket.timeout:
                    continue
                except OSError:
                    break

        thr = threading.Thread(target=accept_loop, daemon=True)
        thr.start()
        try:
            client = trajectdb.TrajectClient(
                f"http://127.0.0.1:{port}",
                timeout=30.0,
                sync_span_timeout=0.35,
                max_retries=3,
                batch_export=False,
            )
            t0 = time.monotonic()
            with client.span("bounded_sync"):
                pass
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 1.5, f"sync span should not stall across retries: {elapsed:.2f}s")
            self.assertEqual(client.failed_spans, 1)
            self.assertEqual(len(accepted), 1, "sync span should make a single bounded attempt")
            client.close()
        finally:
            stop.set()
            for c in accepted:
                try:
                    c.close()
                except Exception:
                    pass
            sock.close()
            thr.join(timeout=2.0)

    def test_trace_tool_non_json_keys_and_cyclic_args_do_not_block_call(self):
        recorded = []
        client = trajectdb.TrajectClient("http://127.0.0.1:9", batch_export=False)
        client.ingest_span = lambda rec: recorded.append(rec) or {}

        called = []

        @client.trace_tool("route")
        def route(costs):
            called.append(1)
            return min(costs.values())

        res = route({("SFO", "JFK"): 310})
        self.assertEqual(res, 310)
        self.assertEqual(called, [1])
        self.assertEqual(len(recorded), 1)
        self.assertEqual(recorded[0]["status"], "OK")

        cyc = {}
        cyc["self"] = cyc

        @client.trace_tool("cyclic")
        def take_cyc(x):
            return "ok"

        self.assertEqual(take_cyc(cyc), "ok")
        self.assertEqual(len(recorded), 2)
        self.assertEqual(recorded[1]["status"], "OK")

    def test_trace_tool_and_trace_agent_support_async_and_record_errors(self):
        recorded = []
        client = trajectdb.TrajectClient("http://127.0.0.1:9", batch_export=False)
        client.ingest_span = lambda rec: recorded.append(rec) or {}

        @client.trace_tool("async_search")
        async def async_search(q):
            await asyncio.sleep(0.08)
            raise RuntimeError("boom")

        @client.trace_agent("async_agent")
        async def async_agent(q):
            await asyncio.sleep(0.05)
            return f"done:{q}"

        async def run():
            with self.assertRaisesRegex(RuntimeError, "boom"):
                await async_search("x")
            out = await async_agent("y")
            self.assertEqual(out, "done:y")

        asyncio.run(run())
        self.assertEqual(len(recorded), 2)
        self.assertEqual(recorded[0]["status"], "ERROR")
        self.assertIn("boom", recorded[0]["status_message"])
        self.assertGreaterEqual(recorded[0]["end_ns"] - recorded[0]["start_ns"], 50_000_000)
        self.assertEqual(recorded[1]["status"], "OK")
        self.assertEqual(recorded[1]["output_text"], "done:y")

    def test_span_in_generator_across_contexts_does_not_raise_or_mask_error(self):
        recorded = []
        client = trajectdb.TrajectClient("http://127.0.0.1:9", batch_export=False)
        client.ingest_span = lambda rec: recorded.append(rec) or {}

        def gen_ok():
            with client.span("stream_ok"):
                yield "tok1"

        g = gen_ok()
        self.assertEqual(contextvars.copy_context().run(next, g), "tok1")
        self.assertIsNone(next(g, None))
        self.assertEqual(len(recorded), 1)
        self.assertEqual(recorded[0]["status"], "OK")

        def gen_err():
            with client.span("stream_err"):
                yield "tok1"
                raise RuntimeError("real_stream_error")

        g2 = gen_err()
        self.assertEqual(contextvars.copy_context().run(next, g2), "tok1")
        with self.assertRaisesRegex(RuntimeError, "real_stream_error"):
            next(g2)

    def test_span_marks_cancelled_async_step_as_error(self):
        recorded = []
        client = trajectdb.TrajectClient("http://127.0.0.1:9", batch_export=False)
        client.ingest_span = lambda rec: recorded.append(rec) or {}

        async def step():
            with client.span("slow_llm", kind="LLM"):
                await asyncio.sleep(5.0)

        async def run():
            with self.assertRaises(asyncio.TimeoutError):
                await asyncio.wait_for(step(), timeout=0.05)

        asyncio.run(run())
        self.assertEqual(len(recorded), 1)
        self.assertEqual(recorded[0]["status"], "ERROR")
        self.assertIn("CancelledError", recorded[0]["status_message"])

    def test_dlpack_cyclic_gc_does_not_deadlock(self):
        stream = _make_tdbdl1_stream(32)
        old_thresh = gc.get_threshold()
        gc.set_threshold(1)
        try:
            ds = dlp.TrajectDbRlvrIterableDataset(stream_bytes=stream, framework=None)
            count = 0
            for batch in ds:
                with batch:
                    cap_legacy = batch["tokens"].__dlpack__()
                    cap_ver = batch["tokens"].__dlpack__(max_version=(1, 0))
                    box = [cap_legacy, cap_ver]
                    box.append(box)
                    del box, cap_legacy, cap_ver
                    consumed = dlp.consume_dlpack_capsule(batch["tokens"].__dlpack__())
                    cbox = [consumed]
                    cbox.append(cbox)
                    consumed["release"]()
                    del cbox, consumed
                    count += 1
            # Deterministic check: GC collecting a cyclic DLPack capsule while _EXPORTS_LOCK is held
            # must not deadlock.
            b0, _ = dlp.decode_dlpack_stream_frame(stream)
            with b0:
                c = b0["tokens"].__dlpack__()
                cyc = [c]
                cyc.append(cyc)
                del cyc, c
            with dlp._EXPORTS_LOCK:
                gc.collect()
            self.assertEqual(count, 32)
            self.assertEqual(dlp.active_dlpack_exports(), 0)
        finally:
            gc.set_threshold(*old_thresh)

    def test_rlvr_dataset_enforces_rank_and_world_size_for_local_files_and_bytes(self):
        stream = _make_tdbdl1_stream(12, rank=0, world_size=1)
        # shard_by_rank=False: a 0/1 stream is not divided by rank (per-rank file written with defaults).
        ds_default = dlp.TrajectDbRlvrIterableDataset(
            stream_bytes=stream, rank=1, world_size=4, shard_by_rank=False
        )
        default_seqs = []
        for b in ds_default:
            default_seqs.append(b.batch_seq)
            b.release()
        self.assertEqual(default_seqs, list(range(12)))

        # With shard_by_rank=True, a 0/1 stream is partitioned across ranks without duplicates or drops.
        seen = []
        for r in range(4):
            ds = dlp.TrajectDbRlvrIterableDataset(
                stream_bytes=stream, rank=r, world_size=4, shard_by_rank=True
            )
            seqs = []
            for b in ds:
                seqs.append(b.batch_seq)
                b.release()
            self.assertEqual(len(seqs), 3)
            seen.extend(seqs)
        self.assertEqual(sorted(seen), list(range(12)))

        # When caller passes world_size > 1, a stream stamped for another rank raises ValueError.
        rank2_stream = _make_tdbdl1_stream(4, rank=2, world_size=4)
        ds_wrong = dlp.TrajectDbRlvrIterableDataset(stream_bytes=rank2_stream, rank=0, world_size=4)
        with self.assertRaises(ValueError) as ctx:
            for b in ds_wrong:
                b.release()
        self.assertIn("rank=2", str(ctx.exception))
        self.assertIn("world_size=4", str(ctx.exception))

        # With default world_size=1, streams stamped with another rank or mixed ranks are read
        # completely and divided by DataLoader worker only.
        ds_other_default = dlp.TrajectDbRlvrIterableDataset(stream_bytes=rank2_stream)
        other_seqs = []
        for b in ds_other_default:
            other_seqs.append(b.batch_seq)
            b.release()
        self.assertEqual(other_seqs, [0, 1, 2, 3])

        mixed_ranks_stream = b"".join(
            dlp.encode_dlpack_stream_frame(
                [("tokens", dlp.DLDataType(dlp.KDL_INT, 64, 1), (4,), struct.pack("<4q", i, i + 1, i + 2, i + 3))],
                epoch=0,
                rank=i % 4,
                world_size=4,
                batch_seq=i,
                flags=dlp.TDBDL1_FLAG_CRC32C,
            )
            for i in range(8)
        )
        mixed_seen = []
        for wid in range(2):
            ds_mixed = dlp.TrajectDbRlvrIterableDataset(
                stream_bytes=mixed_ranks_stream, _worker_info_override=(wid, 2)
            )
            worker_seqs = []
            for b in ds_mixed:
                worker_seqs.append(b.batch_seq)
                b.release()
            self.assertEqual(len(worker_seqs), 4)
            mixed_seen.extend(worker_seqs)
        self.assertEqual(sorted(mixed_seen), list(range(8)))

        # No cursor token saved in state_dict when header rank/world differs from dataset's,
        # so the checkpoint can be loaded back and resumed cleanly.
        import base64

        cur_payload = json.dumps(
            {
                "v": 1,
                "epoch": 0,
                "rank": 0,
                "world_size": 1,
                "seq_cursor": 1,
                "groups_consumed": 1,
                "seed": 0,
                "tenant_id": "t1",
                "min_policy_version": 0,
                "partition_fingerprint": 0,
            }
        ).encode("utf-8")
        cur_crc = dlp.crc32c_append(dlp.crc32c(b"TDBCUR01."), cur_payload)
        cur_tok = f"TDBCUR01.{base64.b64encode(cur_payload).decode('ascii')}.{cur_crc:08x}"
        framed_with_cur = b"".join(
            dlp.encode_dlpack_stream_frame(
                [("tokens", dlp.DLDataType(dlp.KDL_INT, 64, 1), (4,), struct.pack("<4q", i, i + 1, i + 2, i + 3))],
                epoch=0,
                rank=0,
                world_size=1,
                batch_seq=i,
                cursor_token=cur_tok,
            )
            for i in range(4)
        )
        ds_r1 = dlp.TrajectDbRlvrIterableDataset(
            stream_bytes=framed_with_cur, rank=1, world_size=2, tenant_id="t1", shard_by_rank=False
        )
        first_two = []
        for b in ds_r1:
            first_two.append(b.batch_seq)
            b.release()
            if len(first_two) == 2:
                break
        st = ds_r1.state_dict()
        self.assertIsNone(st["cursor"])
        ds_r1_resumed = dlp.TrajectDbRlvrIterableDataset(
            stream_bytes=framed_with_cur, rank=1, world_size=2, tenant_id="t1", shard_by_rank=False
        )
        ds_r1_resumed.load_state_dict(st)
        rest = []
        for b in ds_r1_resumed:
            rest.append(b.batch_seq)
            b.release()
        self.assertEqual(first_two + rest, [0, 1, 2, 3])

    def test_ray_datasource_tasks_only_capture_own_slice_and_survive_file_delete(self):
        stream = _make_tdbdl1_stream(16, payload_ints=2048)
        with tempfile.NamedTemporaryFile(suffix=".tdbdl1", delete=False) as tf:
            tf.write(stream)
            path = tf.name
        try:
            ds_file = dlp.TrajectDbRayDatasource(stream_path=path)
            tasks = ds_file.get_read_tasks(4)
            self.assertEqual(len(tasks), 4)
            # Delete the file before running tasks to verify each task carries its own bytes.
            os.unlink(path)
            total_frames = 0
            seen_seqs = []
            for t in tasks:
                freevars = dict(zip(t.read_fn.__code__.co_freevars, [c.cell_contents for c in (t.read_fn.__closure__ or ())]))
                self.assertNotIn("self", freevars)
                self.assertNotIn("raw", freevars)
                chunk = freevars.get("chunk_bytes", b"")
                self.assertEqual(len(chunk), t.metadata["size_bytes"])
                self.assertLess(len(chunk), len(stream) // 2)
                for b in t():
                    total_frames += 1
                    seen_seqs.append(b.batch_seq)
                    b.release()
            self.assertEqual(total_frames, 16)
            self.assertEqual(sorted(seen_seqs), list(range(16)))

            # parallelism > num_frames with empty tasks after file removal.
            small_stream = _make_tdbdl1_stream(2, payload_ints=16)
            with tempfile.NamedTemporaryFile(suffix=".tdbdl1", delete=False) as tf2:
                tf2.write(small_stream)
                path2 = tf2.name
            try:
                small_tasks = dlp.TrajectDbRayDatasource(stream_path=path2).get_read_tasks(4)
                os.unlink(path2)
                small_seqs = []
                for t in small_tasks:
                    for b in t():
                        small_seqs.append(b.batch_seq)
                        b.release()
                self.assertEqual(sorted(small_seqs), [0, 1])
            finally:
                if os.path.exists(path2):
                    os.unlink(path2)

            ds_bytes = dlp.TrajectDbRayDatasource(stream_bytes=stream)
            btasks = ds_bytes.get_read_tasks(4)
            for t in btasks:
                freevars = dict(zip(t.read_fn.__code__.co_freevars, [c.cell_contents for c in (t.read_fn.__closure__ or ())]))
                self.assertNotIn("self", freevars)
                chunk = freevars.get("chunk_bytes", b"")
                self.assertEqual(len(chunk), t.metadata["size_bytes"])
                self.assertLess(len(chunk), len(stream) // 2)
        finally:
            if os.path.exists(path):
                os.unlink(path)

    def test_torch_trajectory_dataset_shards_by_worker_info_direct_wrapper_and_subclass(self):
        rows = [[i, f"s{i}", "t1"] for i in range(10)]
        expected = sorted(f"s{i}" for i in range(10))

        class FakeClient:
            def query(self, sql):
                return {"columns": ["start_ns", "span_id", "trace_id"], "rows": rows}

        current_info = [None]
        fake_torch = types.ModuleType("torch")
        fake_utils = types.ModuleType("torch.utils")
        fake_data = types.ModuleType("torch.utils.data")
        fake_data.get_worker_info = lambda: current_info[0]
        fake_torch.utils = fake_utils
        fake_utils.data = fake_data

        class ShardingWrapper:
            def __init__(self, inner):
                self.inner = inner

            def __iter__(self):
                info = fake_data.get_worker_info()
                for idx, row in enumerate(self.inner):
                    if info is None or (idx % info.num_workers) == info.id:
                        yield row

        class ShardingSubclass(trajectdb.TorchTrajectoryDataset):
            def __iter__(self):
                info = fake_data.get_worker_info()
                for idx, row in enumerate(super().__iter__()):
                    if info is None or (idx % info.num_workers) == info.id:
                        yield row

        with patch.dict(
            sys.modules,
            {"torch": fake_torch, "torch.utils": fake_utils, "torch.utils.data": fake_data},
        ):
            # 1. Direct TorchTrajectoryDataset with 2 workers: every row once.
            direct_ds = trajectdb.TorchTrajectoryDataset(
                FakeClient(), "SELECT start_ns, span_id, trace_id FROM spans LIMIT 10"
            )
            direct_seen = []
            for wid in range(2):
                current_info[0] = types.SimpleNamespace(id=wid, num_workers=2, dataset=direct_ds)
                direct_seen.extend(r["span_id"] for r in direct_ds)
            self.assertEqual(len(direct_seen), 10)
            self.assertEqual(sorted(direct_seen), expected)

            # 2. Wrapper dataset that shards itself: inner yields all rows, wrapper shards -> every row once.
            wrapped_inner = trajectdb.TorchTrajectoryDataset(
                FakeClient(), "SELECT start_ns, span_id, trace_id FROM spans LIMIT 10"
            )
            wrapper = ShardingWrapper(wrapped_inner)
            wrapper_seen = []
            for wid in range(2):
                current_info[0] = types.SimpleNamespace(id=wid, num_workers=2, dataset=wrapper)
                wrapper_seen.extend(r["span_id"] for r in wrapper)
            self.assertEqual(len(wrapper_seen), 10)
            self.assertEqual(sorted(wrapper_seen), expected)

            # 3. Subclass overriding __iter__ and sharding itself: super().__iter__() yields all rows -> every row once.
            sub_ds = ShardingSubclass(
                FakeClient(), "SELECT start_ns, span_id, trace_id FROM spans LIMIT 10"
            )
            sub_seen = []
            for wid in range(2):
                current_info[0] = types.SimpleNamespace(id=wid, num_workers=2, dataset=sub_ds)
                sub_seen.extend(r["span_id"] for r in sub_ds)
            self.assertEqual(len(sub_seen), 10)
            self.assertEqual(sorted(sub_seen), expected)

            # 4. Subclass that divides SQL in worker_init_fn WITHOUT overriding __iter__ receives all rows of its SQL.
            class SqlSplittingSubclass(trajectdb.TorchTrajectoryDataset):
                pass

            class SplitSqlClient:
                def query(self, sql):
                    if "worker=0" in sql:
                        return {"columns": ["start_ns", "span_id", "trace_id"], "rows": rows[:5]}
                    if "worker=1" in sql:
                        return {"columns": ["start_ns", "span_id", "trace_id"], "rows": rows[5:]}
                    return {"columns": ["start_ns", "span_id", "trace_id"], "rows": rows}

            sql_sub_seen = []
            for wid in range(2):
                w_ds = SqlSplittingSubclass(
                    SplitSqlClient(),
                    f"SELECT start_ns, span_id, trace_id FROM spans WHERE worker={wid}",
                )
                current_info[0] = types.SimpleNamespace(id=wid, num_workers=2, dataset=w_ds)
                w_rows = [r["span_id"] for r in w_ds]
                self.assertEqual(len(w_rows), 5)
                sql_sub_seen.extend(w_rows)
            self.assertEqual(len(sql_sub_seen), 10)
            self.assertEqual(sorted(sql_sub_seen), expected)

            # 5. Direct TorchTrajectoryDataset with deterministic keyset query divides rows across workers.
            keyset_ds = trajectdb.TorchTrajectoryDataset(
                FakeClient(), "SELECT start_ns, span_id, trace_id FROM spans"
            )
            keyset_counts = []
            keyset_seen = []
            for wid in range(2):
                current_info[0] = types.SimpleNamespace(id=wid, num_workers=2, dataset=keyset_ds)
                got = [r["span_id"] for r in keyset_ds]
                keyset_counts.append(len(got))
                keyset_seen.extend(got)
            self.assertEqual(keyset_counts, [5, 5])
            self.assertEqual(sorted(keyset_seen), expected)

    def test_setup_repo_root_cargo_target_dir_and_invalid_lib_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Cargo.toml").write_text('[package]\nname = "other"\n', encoding="utf-8")
            sdist_dir = root / "x" / "trajectdb-1.13.2"
            sdist_dir.mkdir(parents=True)
            fake_setup = sdist_dir / "setup.py"
            fake_setup.write_text((SDK_DIR / "setup.py").read_text(encoding="utf-8"), encoding="utf-8")

            import types

            fake_setuptools = types.ModuleType("setuptools")
            fake_setuptools.Distribution = type("Distribution", (), {"has_ext_modules": lambda self: False})
            fake_setuptools.setup = lambda **kwargs: None
            fake_cmd = types.ModuleType("setuptools.command")
            fake_bdist = types.ModuleType("setuptools.command.bdist_wheel")
            fake_bdist.bdist_wheel = type("bdist_wheel", (), {"get_tag": lambda self: ("py3", "none", "any")})
            fake_build_py = types.ModuleType("setuptools.command.build_py")
            fake_build_py.build_py = type("build_py", (), {"__init__": lambda self, *a, **k: None, "run": lambda self: None, "get_outputs": lambda self, **k: []})

            spec = importlib.util.spec_from_file_location("test_setup_decoy", fake_setup)
            mod = importlib.util.module_from_spec(spec)
            stub_mods = {
                "setuptools": fake_setuptools,
                "setuptools.command": fake_cmd,
                "setuptools.command.bdist_wheel": fake_bdist,
                "setuptools.command.build_py": fake_build_py,
            }
            with patch.dict(os.environ, {}, clear=False), patch.dict(sys.modules, stub_mods):
                os.environ.pop("TRAJECTDB_LIB_PATH", None)
                os.environ.pop("CARGO_TARGET_DIR", None)
                spec.loader.exec_module(mod)
            self.assertIsNone(mod.REPO_ROOT)

            with patch.dict(os.environ, {"TRAJECTDB_LIB_PATH": str(root / "missing.so")}, clear=False):
                with self.assertRaises(RuntimeError):
                    mod._locate_prebuilt_native_lib(None)

            custom_target = root / "cargo_out" / "release"
            custom_target.mkdir(parents=True)
            lib_name = mod._native_lib_names()[0]
            lib_file = custom_target / lib_name
            lib_file.write_bytes(b"ELF")
            fake_repo = root / "trajectdb_repo"
            fake_repo.mkdir()
            with patch.dict(os.environ, {"CARGO_TARGET_DIR": str(root / "cargo_out")}, clear=False):
                os.environ.pop("TRAJECTDB_LIB_PATH", None)
                self.assertIsNone(mod._locate_prebuilt_native_lib(None))
                found = mod._locate_prebuilt_native_lib(fake_repo)
                self.assertEqual(found, lib_file)

            self.assertTrue(mod._is_temporary_path(root))

    def test_batch_cuts_by_byte_size_under_server_limit(self):
        self.assertLess(trajectdb._DEFAULT_MAX_BATCH_BYTES, 96 * 1024 * 1024)
        body_sizes = []
        received = []
        lock = threading.Lock()

        class SizeTrackingHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                data = json.loads(raw.decode("utf-8"))
                with lock:
                    body_sizes.append(len(raw))
                    received.extend(data.get("spans", []))
                body = b'{"ingested":1}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv, thr, url = _start_server(SizeTrackingHandler)
        client = trajectdb.TrajectClient(
            url,
            max_retries=0,
            batch_export=True,
            batch_size=100,
            batch_max_bytes=950,
            batch_flush_secs=60.0,
        )
        try:
            bp = client.batch_processor
            assert bp is not None
            for i in range(6):
                bp.enqueue(
                    {
                        "trace_id": "1" * 32,
                        "span_id": f"{i:016x}",
                        "name": f"sz_{i}",
                        "output_text": "x" * 300,
                    }
                )
            bp.flush(timeout=5.0)
            self.assertEqual(bp.exported_spans, 6)
            self.assertEqual(bp.failed_spans, 0)
            with lock:
                self.assertEqual(len(received), 6)
                self.assertGreaterEqual(len(body_sizes), 3)
                for sz in body_sizes:
                    self.assertLessEqual(sz, 950)
        finally:
            client.close(timeout=2.0)
            _stop_server(srv, thr)

    def test_batch_splits_on_failure_while_server_answers_and_reports_single_span(self):
        for reject_mode in ("reset", "413"):
            with self.subTest(reject_mode=reject_mode):
                received = []
                lock = threading.Lock()

                class CapHandler(http.server.BaseHTTPRequestHandler):
                    def log_message(self, *args):
                        pass

                    def do_GET(self):
                        body = b'{"status":"ok"}'
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)

                    def do_POST(self):
                        length = int(self.headers.get("Content-Length", "0"))
                        if length > 1200:
                            if reject_mode == "reset":
                                self.close_connection = True
                                return
                            self.rfile.read(length)
                            body = b'{"error":"payload too large"}'
                            self.send_response(413)
                            self.send_header("Content-Type", "application/json")
                            self.send_header("Content-Length", str(len(body)))
                            self.end_headers()
                            self.wfile.write(body)
                            return
                        raw = self.rfile.read(length)
                        data = json.loads(raw.decode("utf-8"))
                        with lock:
                            received.extend(data.get("spans", []))
                        body = b'{"ingested":1}'
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)

                srv, thr, url = _start_server(CapHandler)
                errors = []
                client = trajectdb.TrajectClient(
                    url,
                    max_retries=1,
                    backoff_base_secs=0.02,
                    backoff_max_secs=0.05,
                    batch_export=True,
                    batch_size=8,
                    batch_max_bytes=100_000,
                    batch_flush_secs=60.0,
                    on_export_error=lambda batch, exc: errors.append((batch, exc)),
                )
                try:
                    bp = client.batch_processor
                    assert bp is not None
                    bp.enqueue({"trace_id": "2" * 32, "span_id": f"{1:016x}", "name": "ok_1", "output_text": "a" * 350})
                    bp.enqueue({"trace_id": "2" * 32, "span_id": f"{2:016x}", "name": "too_big", "output_text": "b" * 1800})
                    bp.enqueue({"trace_id": "2" * 32, "span_id": f"{3:016x}", "name": "ok_2", "output_text": "c" * 350})
                    bp.enqueue({"trace_id": "2" * 32, "span_id": f"{4:016x}", "name": "ok_3", "output_text": "d" * 350})
                    bp.flush(timeout=5.0)
                    bp.enqueue({"trace_id": "2" * 32, "span_id": f"{5:016x}", "name": "after_ok", "output_text": "e" * 200})
                    bp.flush(timeout=5.0)

                    self.assertEqual(bp.exported_spans, 4)
                    self.assertEqual(bp.failed_spans, 1)
                    self.assertEqual(len(errors), 1)
                    self.assertEqual([s["name"] for s in errors[0][0]], ["too_big"])
                    with lock:
                        self.assertEqual(
                            sorted(s["name"] for s in received),
                            ["after_ok", "ok_1", "ok_2", "ok_3"],
                        )
                finally:
                    client.close(timeout=2.0)
                    _stop_server(srv, thr)

    def test_sync_span_retries_once_on_stale_keepalive_with_same_idempotency_key(self):
        srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv_sock.bind(("127.0.0.1", 0))
        srv_sock.listen(5)
        port = srv_sock.getsockname()[1]

        seen_post_keys = []
        conn_count = 0
        errors = []

        def read_http_request(conn):
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = conn.recv(4096)
                if not chunk:
                    return None, {}, b""
                buf += chunk
            head, rest = buf.split(b"\r\n\r\n", 1)
            lines = head.decode("iso-8859-1").split("\r\n")
            req_line = lines[0]
            hdrs = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    hdrs[k.strip().lower()] = v.strip()
            clen = int(hdrs.get("content-length", "0"))
            while len(rest) < clen:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                rest += chunk
            return req_line, hdrs, rest[:clen]

        def server_loop():
            nonlocal conn_count
            try:
                srv_sock.settimeout(5.0)
                # Connection 1: serve /health keep-alive, then drop the second request on that kept connection.
                c1, _ = srv_sock.accept()
                conn_count += 1
                try:
                    c1.settimeout(5.0)
                    req1, _, _ = read_http_request(c1)
                    if req1 and req1.startswith("GET /health"):
                        body = b'{"status":"ok"}'
                        c1.sendall(
                            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                            b"Connection: keep-alive\r\nContent-Length: "
                            + str(len(body)).encode()
                            + b"\r\n\r\n"
                            + body
                        )
                    req2, hdrs2, _ = read_http_request(c1)
                    if req2 and req2.startswith("POST /api/v1/spans"):
                        seen_post_keys.append(hdrs2.get("idempotency-key"))
                finally:
                    c1.close()

                # Connection 2 (fresh): accept retried span with the exact same Idempotency-Key.
                c2, _ = srv_sock.accept()
                conn_count += 1
                try:
                    c2.settimeout(5.0)
                    req3, hdrs3, _ = read_http_request(c2)
                    if req3 and req3.startswith("POST /api/v1/spans"):
                        seen_post_keys.append(hdrs3.get("idempotency-key"))
                        body = b'{"ingested":1}'
                        c2.sendall(
                            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                            b"Connection: close\r\nContent-Length: "
                            + str(len(body)).encode()
                            + b"\r\n\r\n"
                            + body
                        )
                finally:
                    c2.close()
            except Exception as exc:
                errors.append(exc)

        thr = threading.Thread(target=server_loop, daemon=True)
        thr.start()
        client = trajectdb.TrajectClient(
            f"http://127.0.0.1:{port}",
            timeout=10.0,
            sync_span_timeout=5.0,
            max_retries=0,
            batch_export=False,
        )
        try:
            self.assertEqual(client.health(), {"status": "ok"})
            with client.span("kept_conn_span"):
                pass
            thr.join(timeout=5.0)
            self.assertEqual(errors, [])
            self.assertEqual(client.failed_spans, 0)
            self.assertEqual(conn_count, 2)
            self.assertEqual(len(seen_post_keys), 2)
            self.assertIsNotNone(seen_post_keys[0])
            self.assertEqual(seen_post_keys[0], seen_post_keys[1])
        finally:
            client.close()
            srv_sock.close()

    def test_trace_agent_and_trace_tool_generators_preserve_protocol_and_caller_context(self):
        recorded = []
        client = trajectdb.TrajectClient("http://127.0.0.1:9", batch_export=False)
        client.ingest_span = lambda rec: recorded.append(rec) or {}

        @client.trace_agent("stream_agent")
        def agent_gen(prefix):
            with client.span("inner_step_1"):
                pass
            got = yield f"{prefix}:1"
            with client.span("inner_step_2"):
                pass
            try:
                got2 = yield f"{prefix}:{got}"
            except ValueError as ve:
                yield f"caught:{ve}"
                return f"final:{got}"
            return f"final:{got2}"

        # Verify send(), throw(), StopIteration.value, and clean caller context between yields.
        g = agent_gen("a")
        self.assertIsNone(trajectdb._current_trace_id.get())
        self.assertEqual(next(g), "a:1")
        self.assertIsNone(trajectdb._current_trace_id.get())
        self.assertIsNone(trajectdb._current_span_id.get())
        with client.span("unrelated_caller_span"):
            pass
        self.assertEqual(g.send("two"), "a:two")
        self.assertIsNone(trajectdb._current_trace_id.get())
        self.assertEqual(g.throw(ValueError("recover")), "caught:recover")
        self.assertIsNone(trajectdb._current_trace_id.get())
        with self.assertRaises(StopIteration) as stop_ctx:
            next(g)
        self.assertEqual(stop_ctx.exception.value, "final:two")
        self.assertIsNone(trajectdb._current_trace_id.get())

        by_name = {r["name"]: r for r in recorded}
        agent_rec = by_name["invoke_agent stream_agent"]
        self.assertEqual(agent_rec["status"], "OK")
        self.assertEqual(agent_rec["output_text"], "final:two")
        self.assertEqual(by_name["inner_step_1"]["trace_id"], agent_rec["trace_id"])
        self.assertEqual(by_name["inner_step_1"]["parent_span_id"], agent_rec["span_id"])
        self.assertEqual(by_name["inner_step_2"]["trace_id"], agent_rec["trace_id"])
        self.assertEqual(by_name["inner_step_2"]["parent_span_id"], agent_rec["span_id"])
        self.assertNotEqual(by_name["unrelated_caller_span"]["trace_id"], agent_rec["trace_id"])
        self.assertNotIn("parent_span_id", by_name["unrelated_caller_span"])

        # Verify trace_tool generator close() and unhandled throw().
        recorded.clear()
        closed_flag = []

        @client.trace_tool("stream_tool")
        def tool_gen(x):
            try:
                v = yield x + 1
                yield v + 1
                return "tool_done"
            finally:
                closed_flag.append(True)

        tg = tool_gen(10)
        self.assertEqual(next(tg), 11)
        self.assertIsNone(trajectdb._current_trace_id.get())
        tg.close()
        self.assertEqual(closed_flag, [True])
        self.assertEqual(len(recorded), 1)
        self.assertEqual(recorded[0]["status"], "OK")
        self.assertEqual(recorded[0]["tool_result"], "11")
        self.assertIsNone(trajectdb._current_trace_id.get())

        recorded.clear()
        tg2 = tool_gen(1)
        self.assertEqual(next(tg2), 2)
        with self.assertRaisesRegex(RuntimeError, "abort_gen"):
            tg2.throw(RuntimeError("abort_gen"))
        self.assertEqual(len(recorded), 1)
        self.assertEqual(recorded[0]["status"], "ERROR")
        self.assertIn("abort_gen", recorded[0]["status_message"])
        self.assertIsNone(trajectdb._current_trace_id.get())

        # Verify async generator asend/athrow/aclose and clean caller context between yields.
        recorded.clear()

        @client.trace_tool("async_stream_tool")
        async def async_tool_gen(seed):
            got = yield seed
            try:
                yield f"echo:{got}"
            except ValueError as ve:
                yield f"async_caught:{ve}"

        async def run_async_gen():
            ag = async_tool_gen("start")
            self.assertEqual(await ag.asend(None), "start")
            self.assertIsNone(trajectdb._current_trace_id.get())
            self.assertEqual(await ag.asend("ping"), "echo:ping")
            self.assertIsNone(trajectdb._current_trace_id.get())
            self.assertEqual(await ag.athrow(ValueError("oops")), "async_caught:oops")
            self.assertIsNone(trajectdb._current_trace_id.get())
            await ag.aclose()
            self.assertIsNone(trajectdb._current_trace_id.get())

        asyncio.run(run_async_gen())
        self.assertEqual(len(recorded), 1)
        self.assertEqual(recorded[0]["status"], "OK")
        self.assertEqual(recorded[0]["tool_result"], "async_caught:oops")

    def test_rlvr_ring_sharding_avoids_double_sharding_and_raises_on_empty_assignment(self):
        opened = []

        class FakeLoader:
            def __init__(self, path, **kwargs):
                opened.append(path)

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def __iter__(self):
                return iter(())

        with patch.object(dlp, "TrajectDataLoader", FakeLoader):
            # 1. Default ring_scope="rank": per-rank list is never divided by rank,
            #    even when len(rp) >= world_size * nworkers.
            opened.clear()
            for r in range(2):
                ds = dlp.TrajectDbRlvrIterableDataset(
                    ring_path=["/dev/shm/my_r0.ring", "/dev/shm/my_r1.ring"],
                    rank=r,
                    world_size=2,
                    ring_scope="rank",
                    _worker_info_override=(0, 1),
                )
                list(ds)
            self.assertEqual(
                opened,
                [
                    "/dev/shm/my_r0.ring",
                    "/dev/shm/my_r1.ring",
                    "/dev/shm/my_r0.ring",
                    "/dev/shm/my_r1.ring",
                ],
            )

            opened.clear()
            for wid in range(2):
                ds = dlp.TrajectDbRlvrIterableDataset(
                    ring_path=["/dev/shm/r2_w0.ring", "/dev/shm/r2_w1.ring"],
                    rank=2,
                    world_size=4,
                    ring_scope="rank",
                    _worker_info_override=(wid, 2),
                )
                list(ds)
            self.assertEqual(opened, ["/dev/shm/r2_w0.ring", "/dev/shm/r2_w1.ring"])

            # 2. Single-element per-rank ring list on non-zero rank must not vanish.
            opened.clear()
            ds_one = dlp.TrajectDbRlvrIterableDataset(
                ring_path=["/dev/shm/r3_only.ring"],
                rank=3,
                world_size=4,
                _worker_info_override=(0, 1),
            )
            list(ds_one)
            self.assertEqual(opened, ["/dev/shm/r3_only.ring"])

            # 3. With ring_scope="global", divide by rank first (rp[rank::world_size]), then [wid::nworkers].
            opened.clear()
            global_rings = [f"/dev/shm/ring_{i}.ring" for i in range(4)]
            per_rw = {}
            for r in range(2):
                for wid in range(2):
                    opened.clear()
                    ds = dlp.TrajectDbRlvrIterableDataset(
                        ring_path=global_rings,
                        rank=r,
                        world_size=2,
                        ring_scope="global",
                        _worker_info_override=(wid, 2),
                    )
                    list(ds)
                    per_rw[(r, wid)] = list(opened)
            self.assertEqual(
                per_rw,
                {
                    (0, 0): ["/dev/shm/ring_0.ring"],
                    (0, 1): ["/dev/shm/ring_2.ring"],
                    (1, 0): ["/dev/shm/ring_1.ring"],
                    (1, 1): ["/dev/shm/ring_3.ring"],
                },
            )

            # 4. More workers than rings: worker without a ring returns nothing when another worker
            #    of the same rank has a ring.
            opened.clear()
            ds_w0 = dlp.TrajectDbRlvrIterableDataset(
                ring_path=["/dev/shm/only_one.ring"],
                rank=0,
                world_size=2,
                _worker_info_override=(0, 2),
            )
            ds_w1 = dlp.TrajectDbRlvrIterableDataset(
                ring_path=["/dev/shm/only_one.ring"],
                rank=0,
                world_size=2,
                _worker_info_override=(1, 2),
            )
            self.assertEqual(list(ds_w0), [])
            self.assertEqual(list(ds_w1), [])
            self.assertEqual(opened, ["/dev/shm/only_one.ring"])

            # Same for ring_scope="global" when each rank gets 1 ring across 2 workers.
            opened.clear()
            for r in range(2):
                for wid in range(2):
                    list(
                        dlp.TrajectDbRlvrIterableDataset(
                            ring_path=["/dev/shm/g0.ring", "/dev/shm/g1.ring"],
                            rank=r,
                            world_size=2,
                            ring_scope="global",
                            _worker_info_override=(wid, 2),
                        )
                    )
            self.assertEqual(opened, ["/dev/shm/g0.ring", "/dev/shm/g1.ring"])

            # 5. Raise ValueError when NO worker of the rank gets a ring (or invalid ring_scope).
            with self.assertRaises(ValueError):
                dlp.TrajectDbRlvrIterableDataset(
                    ring_path=["/dev/shm/r0.ring"], ring_scope="invalid"
                )
            with self.assertRaises(ValueError):
                list(
                    dlp.TrajectDbRlvrIterableDataset(
                        ring_path=[],
                        rank=0,
                        world_size=2,
                        _worker_info_override=(0, 1),
                    )
                )
            with self.assertRaises(ValueError):
                list(
                    dlp.TrajectDbRlvrIterableDataset(
                        ring_path=["/dev/shm/only_one.ring"],
                        rank=1,
                        world_size=2,
                        ring_scope="global",
                        _worker_info_override=(0, 2),
                    )
                )
            with self.assertRaises(ValueError):
                list(
                    dlp.TrajectDbRlvrIterableDataset(
                        ring_path={0: "/dev/shm/r0.ring"},
                        rank=1,
                        world_size=2,
                        _worker_info_override=(0, 1),
                    )
                )

    def test_import_trajectdb_does_not_import_torch_and_builds_dataset_lazily(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_torch_dir = Path(tmp) / "torch" / "utils"
            fake_torch_dir.mkdir(parents=True)
            (Path(tmp) / "torch" / "__init__.py").write_text("", encoding="utf-8")
            (Path(tmp) / "torch" / "utils" / "__init__.py").write_text("", encoding="utf-8")
            (fake_torch_dir / "data.py").write_text(
                "class IterableDataset:\n    pass\n\ndef get_worker_info():\n    return None\n",
                encoding="utf-8",
            )
            script = (
                f"import sys; sys.path.insert(0, {str(SDK_DIR)!r}); sys.path.insert(0, {tmp!r}); "
                "import trajectdb; "
                "assert 'torch' not in sys.modules, 'torch imported eagerly at module import time'; "
                "cls = trajectdb.TorchTrajectoryDataset; "
                "assert 'torch' in sys.modules; "
                "import torch.utils.data; "
                "assert issubclass(cls, torch.utils.data.IterableDataset); "
                "assert 'TorchTrajectoryDataset' in dir(trajectdb); "
                "print('LAZY_TORCH_OK')"
            )
            proc = subprocess.run([sys.executable, "-I", "-c", script], capture_output=True, text=True, timeout=10)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("LAZY_TORCH_OK", proc.stdout)

            no_torch_script = (
                f"import sys; sys.path.insert(0, {str(SDK_DIR)!r}); sys.modules['torch'] = None; "
                "import trajectdb; "
                "cls = trajectdb.TorchTrajectoryDataset; "
                "assert cls.__name__ == 'TorchTrajectoryDataset'; "
                "print('NO_TORCH_OK')"
            )
            proc2 = subprocess.run([sys.executable, "-I", "-c", no_torch_script], capture_output=True, text=True, timeout=10)
            self.assertEqual(proc2.returncode, 0, proc2.stdout + proc2.stderr)
            self.assertIn("NO_TORCH_OK", proc2.stdout)

    def test_loader_accepts_user_owned_temp_build_meta_and_rejects_relative_cargo_target_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            fake_site = root / "site"
            fake_repo = root / "repo"
            fake_cwd = root / "cwd"
            other_target = root / "other_target" / "release"
            fake_site.mkdir()
            (fake_repo / "target" / "release").mkdir(parents=True)
            (fake_cwd / "target" / "release").mkdir(parents=True)
            other_target.mkdir(parents=True)

            lib_name = trajectdb._native_library_names()[0]
            (fake_site / "trajectdb.py").write_text((SDK_DIR / "trajectdb.py").read_text(encoding="utf-8"), encoding="utf-8")
            repo_lib = fake_repo / "target" / "release" / lib_name
            repo_lib.write_bytes(b"repo")
            (fake_cwd / "target" / "release" / lib_name).write_bytes(b"cwd")
            (other_target / lib_name).write_bytes(b"other")
            (fake_site / "_trajectdb_build_meta.py").write_text(
                f"SOURCE_REPO_ROOT = {str(fake_repo)!r}\nBUNDLED_LIB_NAME = None\n",
                encoding="utf-8",
            )

            env = os.environ.copy()
            env["PYTHONPATH"] = str(fake_site)
            env.pop("TRAJECTDB_LIB_PATH", None)
            env["CARGO_TARGET_DIR"] = str(root / "other_target")
            proc = subprocess.run(
                [sys.executable, "-c", "import trajectdb; print(trajectdb._find_native_library())"],
                cwd=fake_cwd,
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertEqual(Path(proc.stdout.strip()).resolve(), repo_lib.resolve())

            # Remove build meta and set a relative CARGO_TARGET_DIR: must NEVER pick up CWD lib.
            (fake_site / "_trajectdb_build_meta.py").unlink()
            env["CARGO_TARGET_DIR"] = "target"
            proc2 = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    (
                        "import os\n"
                        "for k in ('LD_LIBRARY_PATH','DYLD_LIBRARY_PATH','DYLD_FALLBACK_LIBRARY_PATH'):\n"
                        "    os.environ.pop(k, None)\n"
                        "import trajectdb\n"
                        "try:\n"
                        "    print(trajectdb._find_native_library())\n"
                        "except trajectdb.TrajectEmbeddedError:\n"
                        "    print('NOT_FOUND')\n"
                    ),
                ],
                cwd=fake_cwd,
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(proc2.returncode, 0, proc2.stdout + proc2.stderr)
            out2 = proc2.stdout.strip()
            if out2 != "NOT_FOUND":
                self.assertNotIn(fake_cwd.resolve(), Path(out2).resolve().parents)

    def test_batch_outage_ttl_lookup_ssl_classification_and_probe_rules(self):
        self.assertEqual(trajectdb._DEFAULT_OUTAGE_RETRY_TTL_SECS, 15 * 60.0)

        # Lookup error: only EAI_AGAIN is kept for outage retry.
        eai_noname = getattr(socket, "EAI_NONAME", -2)
        eai_again = getattr(socket, "EAI_AGAIN", -3)
        self.assertFalse(
            trajectdb.BatchSpanProcessor._is_retryable_outage_error(
                socket.gaierror(eai_noname, "name not known")
            )
        )
        self.assertTrue(
            trajectdb.BatchSpanProcessor._is_retryable_outage_error(
                socket.gaierror(eai_again, "try again")
            )
        )

        # SSLError: only SSLEOFError and SSLZeroReturnError are kept for outage retry.
        self.assertFalse(
            trajectdb.BatchSpanProcessor._is_retryable_outage_error(
                ssl.SSLError(1, "client cert rejected")
            )
        )
        self.assertFalse(
            trajectdb.BatchSpanProcessor._is_retryable_outage_error(
                ssl.SSLCertVerificationError(1, "cert verify failed")
            )
        )
        self.assertTrue(
            trajectdb.BatchSpanProcessor._is_retryable_outage_error(ssl.SSLEOFError("eof"))
        )
        self.assertTrue(
            trajectdb.BatchSpanProcessor._is_retryable_outage_error(
                ssl.SSLZeroReturnError("zero return")
            )
        )

        # Probe: every HTTP status except 429, 502, 503, 504 means "the server answers".
        probe_status = [200]

        class ProbeHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                body = b'{"status":"x"}'
                self.send_response(probe_status[0])
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv, thr, url = _start_server(ProbeHandler)
        client = trajectdb.TrajectClient(url, max_retries=0, batch_export=True, batch_flush_secs=60.0)
        try:
            bp = client.batch_processor
            assert bp is not None
            for code in (200, 204, 301, 400, 401, 403, 404, 500):
                probe_status[0] = code
                self.assertTrue(bp._server_is_responding(1.0), f"status {code} should mean server answers")
            for code in (429, 502, 503, 504):
                probe_status[0] = code
                self.assertFalse(bp._server_is_responding(1.0), f"status {code} should mean server unavailable")
        finally:
            client.close(timeout=2.0)
            _stop_server(srv, thr)

        # Bounded retry TTL: endless 503 expires, counts failed_spans, calls on_export_error once, and moves on.
        fail_503 = threading.Event()
        fail_503.set()
        received = []
        lock = threading.Lock()

        class Outage503Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                data = json.loads(self.rfile.read(length).decode("utf-8"))
                if fail_503.is_set():
                    body = b'{"error":"down"}'
                    self.send_response(503)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                with lock:
                    received.extend(data.get("spans", []))
                body = b'{"ok":true}'
                try:
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                except OSError:
                    pass

        srv2, thr2, url2 = _start_server(Outage503Handler)
        errors = []
        client2 = trajectdb.TrajectClient(
            url2,
            max_retries=1,
            backoff_base_secs=0.05,
            backoff_max_secs=0.06,
            batch_export=True,
            batch_size=4,
            batch_flush_secs=0.05,
            on_export_error=lambda batch, exc: errors.append((batch, exc)),
        )
        try:
            bp2 = client2.batch_processor
            assert bp2 is not None
            bp2._max_retry_age_secs = 0.25
            for i in range(2):
                bp2.enqueue({"trace_id": "a" * 32, "span_id": f"{i:016x}", "name": f"ttl_{i}"})
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline and bp2.failed_spans < 2:
                time.sleep(0.03)
            self.assertEqual(bp2.failed_spans, 2)
            self.assertEqual(len(errors), 1)
            fail_503.clear()
            bp2.enqueue({"trace_id": "a" * 32, "span_id": "0" * 15 + "9", "name": "after_ttl"})
            self.assertTrue(bp2.flush(timeout=5.0))
            with lock:
                self.assertEqual([s["name"] for s in received], ["after_ttl"])
        finally:
            client2.close(timeout=2.0)
            _stop_server(srv2, thr2)

    def test_batch_keeps_502_504_and_409_without_splitting_and_splits_only_on_second_timeout(self):
        for bad_code in (502, 504):
            with self.subTest(bad_code=bad_code):
                down = threading.Event()
                down.set()
                seen_keys = []
                batch_lens = []
                received = []
                lock = threading.Lock()

                class ShardDownHandler(http.server.BaseHTTPRequestHandler):
                    def log_message(self, *args):
                        pass

                    def do_GET(self):
                        body = b'{"status":"ok"}'
                        self.send_response(200)
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)

                    def do_POST(self):
                        length = int(self.headers.get("Content-Length", "0"))
                        data = json.loads(self.rfile.read(length).decode("utf-8"))
                        with lock:
                            seen_keys.append(self.headers.get("Idempotency-Key"))
                            batch_lens.append(len(data.get("spans", [])))
                        if down.is_set():
                            body = b'{"error":"shard down"}'
                            self.send_response(bad_code)
                            self.send_header("Content-Length", str(len(body)))
                            self.end_headers()
                            self.wfile.write(body)
                            return
                        with lock:
                            received.extend(data.get("spans", []))
                        body = b'{"ok":true}'
                        self.send_response(200)
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)

                srv, thr, url = _start_server(ShardDownHandler)
                client = trajectdb.TrajectClient(
                    url,
                    max_retries=1,
                    backoff_base_secs=0.05,
                    backoff_max_secs=0.08,
                    batch_export=True,
                    batch_size=4,
                    batch_flush_secs=60.0,
                )
                try:
                    bp = client.batch_processor
                    assert bp is not None
                    for i in range(4):
                        bp.enqueue({"trace_id": "3" * 32, "span_id": f"{i:016x}", "name": f"s{i}"})
                    self.assertFalse(bp.flush(timeout=3.0))
                    self.assertEqual(bp.failed_spans, 0)
                    down.clear()
                    self.assertTrue(bp.flush(timeout=5.0))
                    self.assertEqual(bp.exported_spans, 4)
                    with lock:
                        self.assertEqual(len(received), 4)
                        self.assertTrue(all(n == 4 for n in batch_lens), f"unexpected split on {bad_code}: {batch_lens}")
                        self.assertEqual(len(set(seen_keys)), 1)
                finally:
                    client.close(timeout=2.0)
                    _stop_server(srv, thr)

        # 409 in-flight never splits (even after timeout), and keeps the same Idempotency-Key.
        in_flight = threading.Event()
        in_flight.set()
        keys_409 = []
        lens_409 = []
        calls_409 = [0]
        lock409 = threading.Lock()

        class Conflict409Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                body = b'{"status":"ok"}'
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                data = json.loads(self.rfile.read(length).decode("utf-8"))
                with lock409:
                    calls_409[0] += 1
                    n = calls_409[0]
                    keys_409.append(self.headers.get("Idempotency-Key"))
                    lens_409.append(len(data.get("spans", [])))
                if in_flight.is_set():
                    if n == 1:
                        time.sleep(0.25)
                        return
                    body = b'{"error":"in flight"}'
                    self.send_response(409)
                    self.send_header("Retry-After", "0.02")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                body = b'{"ok":true}'
                try:
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                except OSError:
                    pass

        srv409, thr409, url409 = _start_server(Conflict409Handler)
        client409 = trajectdb.TrajectClient(
            url409,
            timeout=0.1,
            max_retries=1,
            backoff_base_secs=0.05,
            backoff_max_secs=0.08,
            batch_export=True,
            batch_size=4,
            batch_flush_secs=60.0,
        )
        try:
            bp409 = client409.batch_processor
            assert bp409 is not None
            for i in range(4):
                bp409.enqueue({"trace_id": "4" * 32, "span_id": f"{i:016x}", "name": f"c{i}"})
            self.assertFalse(bp409.flush(timeout=3.0))
            in_flight.clear()
            self.assertTrue(bp409.flush(timeout=5.0))
            self.assertEqual(bp409.exported_spans, 4)
            with lock409:
                self.assertTrue(all(n == 4 for n in lens_409), f"must never split on 409: {lens_409}")
                self.assertEqual(len(set(keys_409)), 1)
        finally:
            client409.close(timeout=2.0)
            _stop_server(srv409, thr409)

        # Timeout splits ONLY after the same batch timed out twice (not on a single timeout).
        slow_received = []
        slow_lens = []
        slow_lock = threading.Lock()

        class SlowLargeHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                body = b'{"status":"ok"}'
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                data = json.loads(self.rfile.read(length).decode("utf-8"))
                spans = data.get("spans", [])
                with slow_lock:
                    slow_lens.append(len(spans))
                if len(spans) > 2:
                    time.sleep(0.25)
                    return
                with slow_lock:
                    slow_received.extend(spans)
                body = b'{"ok":true}'
                try:
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                except OSError:
                    pass

        srv_to, thr_to, url_to = _start_server(SlowLargeHandler)
        # With max_retries=0 (single timeout only), must NOT split.
        c_no_split = trajectdb.TrajectClient(
            url_to, timeout=0.08, max_retries=0, batch_export=True, batch_size=4, batch_flush_secs=60.0
        )
        try:
            bp_ns = c_no_split.batch_processor
            assert bp_ns is not None
            for i in range(4):
                bp_ns.enqueue({"trace_id": "5" * 32, "span_id": f"{i:016x}", "name": f"ns{i}"})
            bp_ns.flush(timeout=3.0)
            self.assertEqual(bp_ns.failed_spans, 4)
            with slow_lock:
                self.assertEqual(slow_lens, [4])
        finally:
            c_no_split.close(timeout=2.0)

        # With max_retries=1 (same batch times out twice), splits and succeeds.
        with slow_lock:
            slow_lens.clear()
            slow_received.clear()
        c_split = trajectdb.TrajectClient(
            url_to,
            timeout=0.08,
            max_retries=1,
            backoff_base_secs=0.02,
            backoff_max_secs=0.04,
            batch_export=True,
            batch_size=4,
            batch_flush_secs=60.0,
        )
        try:
            bp_s = c_split.batch_processor
            assert bp_s is not None
            for i in range(4):
                bp_s.enqueue({"trace_id": "6" * 32, "span_id": f"{i:016x}", "name": f"sp{i}"})
            self.assertTrue(bp_s.flush(timeout=5.0))
            self.assertEqual(bp_s.exported_spans, 4)
            with slow_lock:
                self.assertEqual(slow_lens[:2], [4, 4])
                self.assertEqual(len(slow_received), 4)
        finally:
            c_split.close(timeout=2.0)
            _stop_server(srv_to, thr_to)

    def test_sync_span_retries_transient_503_and_429_within_deadline(self):
        for fail_code in (503, 429):
            with self.subTest(fail_code=fail_code):
                attempts = [0]

                class RetryOnceHandler(http.server.BaseHTTPRequestHandler):
                    def log_message(self, *args):
                        pass

                    def do_POST(self):
                        length = int(self.headers.get("Content-Length", "0"))
                        self.rfile.read(length)
                        attempts[0] += 1
                        if attempts[0] == 1:
                            body = b'{"error":"busy"}'
                            self.send_response(fail_code)
                            self.send_header("Retry-After", "0.02")
                            self.send_header("Content-Length", str(len(body)))
                            self.end_headers()
                            self.wfile.write(body)
                            return
                        body = b'{"accepted":1}'
                        self.send_response(200)
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)

                srv, thr, url = _start_server(RetryOnceHandler)
                client = trajectdb.TrajectClient(
                    url,
                    timeout=5.0,
                    sync_span_timeout=2.0,
                    max_retries=2,
                    backoff_base_secs=0.02,
                    batch_export=False,
                )
                try:
                    with client.span(f"retry_{fail_code}"):
                        pass
                    self.assertEqual(attempts[0], 2)
                    self.assertEqual(client.failed_spans, 0)
                finally:
                    client.close()
                    _stop_server(srv, thr)

    def test_flush_returns_when_own_spans_sent_and_outage_wait_not_cut_short(self):
        post_times = []
        fail_outage = threading.Event()
        fail_outage.set()
        lock = threading.Lock()

        class OutageTimingHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                self.rfile.read(length)
                with lock:
                    post_times.append(time.monotonic())
                if fail_outage.is_set():
                    body = b'{"error":"outage"}'
                    self.send_response(503)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                body = b'{"ok":true}'
                try:
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                except OSError:
                    pass

        srv, thr, url = _start_server(OutageTimingHandler)
        client = trajectdb.TrajectClient(
            url,
            max_retries=1,
            backoff_base_secs=0.6,
            backoff_max_secs=0.6,
            batch_export=True,
            batch_size=2,
            batch_flush_secs=60.0,
        )
        try:
            bp = client.batch_processor
            assert bp is not None
            # Trigger outage on first batch.
            for i in range(2):
                bp.enqueue({"trace_id": "7" * 32, "span_id": f"{i:016x}", "name": f"out_{i}"})
            self.assertFalse(bp.flush(timeout=3.0))
            with lock:
                count_after_first = len(post_times)
            # Enqueue many more full batches during the 0.6s outage backoff; must NOT cut wait short.
            for i in range(10):
                bp.enqueue({"trace_id": "7" * 32, "span_id": f"{100 + i:016x}", "name": f"spam_{i}"})
            time.sleep(0.25)
            with lock:
                self.assertEqual(
                    len(post_times),
                    count_after_first,
                    "new spans must not wake outage backoff early",
                )
            fail_outage.clear()
            self.assertTrue(bp.flush(timeout=5.0))
        finally:
            client.close(timeout=2.0)
            _stop_server(srv, thr)

        # flush() returns True as soon as its own spans finish, even if newer spans keep arriving.
        slow_batches = [0]

        class PacedHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                self.rfile.read(length)
                slow_batches[0] += 1
                if slow_batches[0] >= 2:
                    time.sleep(0.4)
                body = b'{"ok":true}'
                try:
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                except OSError:
                    pass

        srv2, thr2, url2 = _start_server(PacedHandler)
        c2 = trajectdb.TrajectClient(
            url2, max_retries=0, batch_export=True, batch_size=2, batch_flush_secs=60.0
        )
        try:
            bp2 = c2.batch_processor
            assert bp2 is not None
            bp2.enqueue({"trace_id": "8" * 32, "span_id": "1" * 16, "name": "own_1"})
            bp2.enqueue({"trace_id": "8" * 32, "span_id": "2" * 16, "name": "own_2"})
            # Queue slower trailing batches after own spans, flush own_1..own_2 first.
            stop_spam = threading.Event()

            def spammer():
                idx = 10
                while not stop_spam.is_set() and idx < 20:
                    bp2.enqueue({"trace_id": "8" * 32, "span_id": f"{idx:016x}", "name": f"extra_{idx}"})
                    idx += 1
                    time.sleep(0.02)

            t0 = time.monotonic()
            ok = bp2.flush(timeout=2.0)
            elapsed = time.monotonic() - t0
            self.assertTrue(ok)
            self.assertLess(elapsed, 0.35)
            # Start spammer before flush returns for a fresh target_seq.
            bp2.enqueue({"trace_id": "8" * 32, "span_id": "3" * 16, "name": "own_3"})
            bp2.enqueue({"trace_id": "8" * 32, "span_id": "4" * 16, "name": "own_4"})
            sp_thr = threading.Thread(target=spammer, daemon=True)
            sp_thr.start()
            t1 = time.monotonic()
            ok2 = bp2.flush(timeout=3.0)
            elapsed2 = time.monotonic() - t1
            stop_spam.set()
            sp_thr.join(timeout=2.0)
            self.assertTrue(ok2)
            # Should finish right after its own batch (~0.4s), not wait for all 5 trailing batches (~2.0s).
            self.assertLess(elapsed2, 1.2)
        finally:
            c2.close(timeout=2.0)
            _stop_server(srv2, thr2)

    def test_atexit_leaves_processor_open_and_rlock_deque_gc_reentry_safe(self):
        srv, thr, url = _start_server(
            type(
                "OkH",
                (http.server.BaseHTTPRequestHandler,),
                {
                    "log_message": lambda *a: None,
                    "do_POST": lambda self: (
                        self.rfile.read(int(self.headers.get("Content-Length", "0"))),
                        self.send_response(200),
                        self.send_header("Content-Length", "11"),
                        self.end_headers(),
                        self.wfile.write(b'{"ok":true}'),
                    ),
                },
            )
        )
        client = trajectdb.TrajectClient(
            url, max_retries=0, batch_export=True, batch_flush_secs=60.0
        )
        try:
            bp = client.batch_processor
            assert bp is not None
            import collections

            self.assertIsInstance(bp._queue, collections.deque)

            # Exit handler flushes and leaves processor open.
            bp.enqueue({"trace_id": "9" * 32, "span_id": "1" * 16, "name": "pre_atexit"})
            assert bp._atexit_cb is not None
            bp._atexit_cb()
            self.assertEqual(bp.exported_spans, 1)
            self.assertFalse(bp._stop.is_set())
            self.assertTrue(
                bp.enqueue({"trace_id": "9" * 32, "span_id": "2" * 16, "name": "post_atexit"})
            )
            self.assertTrue(bp.flush(timeout=5.0))
            self.assertEqual(bp.exported_spans, 2)

            # GC closing a traced generator while _state_lock and _conn_lock and _pool._lock are held
            # must not deadlock.
            @client.trace_agent("gc_gen")
            def gc_gen():
                yield "step1"
                yield "step2"

            g = gc_gen()
            self.assertEqual(next(g), "step1")
            cyc = [g]
            cyc.append(cyc)
            del g, cyc
            with bp._state_lock, bp._conn_lock, client._pool._lock:
                gc.collect()
            self.assertTrue(bp.flush(timeout=5.0))
            self.assertEqual(bp.exported_spans, 3)
        finally:
            client.close(timeout=2.0)
            _stop_server(srv, thr)

    @unittest.skipUnless(hasattr(os, "fork"), "requires POSIX fork")
    def test_fork_renews_pool_lock_and_closed_processor_shutdown_safe(self):
        class OkHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                body = b'{"status":"ok"}'
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv, thr, url = _start_server(OkHandler)
        try:
            script = f"""
import os, sys, threading
sys.path.insert(0, {str(SDK_DIR)!r})
import trajectdb
client = trajectdb.TrajectClient({url!r}, batch_export=True, batch_flush_secs=60.0)
closed_client = trajectdb.TrajectClient({url!r}, batch_export=True, batch_flush_secs=60.0)
closed_bp = closed_client.batch_processor
closed_client.close(timeout=2.0)

locked = threading.Event()
release = threading.Event()
def hold_pool_lock():
    with client._pool._lock:
        locked.set()
        release.wait(timeout=5.0)

t = threading.Thread(target=hold_pool_lock, daemon=True)
t.start()
assert locked.wait(timeout=2.0)
pid = os.fork()
if pid == 0:
    # Must not deadlock even though parent thread held _pool._lock during fork!
    res = client.health()
    assert res == {{"status": "ok"}}, res
    # Closing an already-stopped processor in child must not raise on unstarted thread join.
    closed_bp.shutdown(timeout=1.0)
    client.close(timeout=2.0)
    os._exit(0)
else:
    release.set()
    t.join(timeout=2.0)
    _, status = os.waitpid(pid, 0)
    client.close(timeout=2.0)
    sys.exit(os.waitstatus_to_exitcode(status))
"""
            proc = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=15)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        finally:
            _stop_server(srv, thr)

    def test_generator_captures_context_and_args_at_call_time_sys_exit_0_and_close_value(self):
        recorded = []
        client = trajectdb.TrajectClient("http://127.0.0.1:9", batch_export=False)
        client.ingest_span = lambda rec: recorded.append(rec) or {}

        @client.trace_tool("lazy_tool")
        def lazy_gen(items):
            with client.span("inner_child"):
                pass
            yield len(items)

        @client.trace_tool("lazy_async_tool")
        async def lazy_async_gen(items):
            yield len(items)

        # Capture parent trace/span and mutable args at CALL time, before exiting parent or mutating args.
        arg_list = ["initial"]
        with client.span("parent_span") as parent_rec:
            parent_tid = parent_rec["trace_id"]
            parent_sid = parent_rec["span_id"]
            g = lazy_gen(arg_list)
            ag = lazy_async_gen(arg_list)
        arg_list.append("mutated_after_call")
        self.assertIsNone(trajectdb._current_trace_id.get())
        self.assertEqual(list(g), [2])

        async def drain_ag():
            return [x async for x in ag]

        self.assertEqual(asyncio.run(drain_ag()), [2])

        by_name = {r["name"]: r for r in recorded}
        sync_rec = by_name["execute_tool lazy_tool"]
        async_rec = by_name["execute_tool lazy_async_tool"]
        self.assertEqual(sync_rec["trace_id"], parent_tid)
        self.assertEqual(sync_rec["parent_span_id"], parent_sid)
        self.assertIn("initial", sync_rec["tool_args"])
        self.assertNotIn("mutated_after_call", sync_rec["tool_args"])
        self.assertEqual(by_name["inner_child"]["trace_id"], parent_tid)
        self.assertEqual(by_name["inner_child"]["parent_span_id"], sync_rec["span_id"])
        self.assertEqual(async_rec["trace_id"], parent_tid)
        self.assertEqual(async_rec["parent_span_id"], parent_sid)
        self.assertIn("initial", async_rec["tool_args"])
        self.assertNotIn("mutated_after_call", async_rec["tool_args"])

        # sys.exit(0) / sys.exit() is NOT an error; sys.exit(1) IS an error.
        recorded.clear()
        with self.assertRaises(SystemExit):
            with client.span("clean_exit_0"):
                sys.exit(0)
        with self.assertRaises(SystemExit):
            with client.span("clean_exit_none"):
                sys.exit()
        with self.assertRaises(SystemExit):
            with client.span("err_exit_1"):
                sys.exit(1)
        with self.assertRaises(SystemExit):
            with client.span("err_exit_str"):
                sys.exit("0")

        @client.trace_agent("gen_exit_0")
        def gen_exit_0():
            yield 1
            sys.exit(0)

        gx = gen_exit_0()
        self.assertEqual(next(gx), 1)
        with self.assertRaises(SystemExit):
            next(gx)

        by_name = {r["name"]: r for r in recorded}
        self.assertEqual(by_name["clean_exit_0"]["status"], "OK")
        self.assertEqual(by_name["clean_exit_none"]["status"], "OK")
        self.assertEqual(by_name["err_exit_1"]["status"], "ERROR")
        self.assertEqual(by_name["err_exit_str"]["status"], "ERROR")
        self.assertEqual(by_name["invoke_agent gen_exit_0"]["status"], "OK")

        # close() return value forwarded (Python 3.13+ returns StopIteration.value from close()).
        recorded.clear()

        @client.trace_agent("close_val_gen")
        def close_val_gen():
            try:
                yield "v1"
            except GeneratorExit:
                return "closed_result"

        gc_test = close_val_gen()
        self.assertEqual(next(gc_test), "v1")
        if sys.version_info >= (3, 13):
            self.assertEqual(gc_test.close(), "closed_result")
        else:
            self.assertIsNone(gc_test.close())

            # Simulate Python 3.13's inner.close() returning a value and verify _drive returns it.
            class _ReturningCloseGen:
                def send(self, val):
                    return "v1"

                def close(self):
                    return "closed_result_313"

            wrapped = client._wrap_sync_generator(
                lambda: _ReturningCloseGen(),
                span_name="invoke_agent close_val_sim",
                kind="AGENT",
                result_field="output_text",
            )
            g_sim = wrapped()
            self.assertEqual(next(g_sim), "v1")
            with self.assertRaises(StopIteration) as stop_ctx:
                g_sim.throw(GeneratorExit)
            self.assertEqual(stop_ctx.exception.value, "closed_result_313")

    def test_loading_refused_dir_reason_no_edge_and_relative_lib_path_from_repo_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            fake_site = root / "site"
            fake_repo = root / "repo"
            fake_cwd = root / "other_cwd"
            fake_site.mkdir()
            (fake_repo / "target" / "edge").mkdir(parents=True)
            (fake_repo / "target" / "release").mkdir(parents=True)
            fake_cwd.mkdir()

            lib_name = trajectdb._native_library_names()[0]
            (fake_site / "trajectdb.py").write_text(
                (SDK_DIR / "trajectdb.py").read_text(encoding="utf-8"), encoding="utf-8"
            )
            (fake_repo / "Cargo.toml").write_text('[package]\nname = "trajectdb"\n', encoding="utf-8")
            # Plant lib ONLY in target/edge: must NOT be discovered!
            (fake_repo / "target" / "edge" / lib_name).write_bytes(b"edge_only")
            (fake_site / "_trajectdb_build_meta.py").write_text(
                f"SOURCE_REPO_ROOT = {str(fake_repo)!r}\nBUNDLED_LIB_NAME = None\n",
                encoding="utf-8",
            )

            env = os.environ.copy()
            env["PYTHONPATH"] = str(fake_site)
            env.pop("TRAJECTDB_LIB_PATH", None)
            env.pop("CARGO_TARGET_DIR", None)
            proc_edge = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    (
                        "import os\n"
                        "for k in ('LD_LIBRARY_PATH','DYLD_LIBRARY_PATH','DYLD_FALLBACK_LIBRARY_PATH'):\n"
                        "    os.environ.pop(k, None)\n"
                        "import trajectdb\n"
                        "assert all(not d.endswith('/edge') and not d.endswith('\\\\edge') for d in trajectdb._candidate_native_search_dirs())\n"
                        "print('NO_EDGE_OK')\n"
                    ),
                ],
                cwd=fake_cwd,
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(proc_edge.returncode, 0, proc_edge.stdout + proc_edge.stderr)
            self.assertIn("NO_EDGE_OK", proc_edge.stdout)

            # Relative TRAJECTDB_LIB_PATH resolved against repo root in both trajectdb.py and setup.py.
            rel_lib = fake_repo / "custom_out" / lib_name
            rel_lib.parent.mkdir(parents=True)
            rel_lib.write_bytes(b"rel_lib")
            env_rel = env.copy()
            env_rel["TRAJECTDB_LIB_PATH"] = f"custom_out/{lib_name}"
            proc_rel = subprocess.run(
                [sys.executable, "-c", "import trajectdb; print(trajectdb._find_native_library())"],
                cwd=fake_cwd,
                env=env_rel,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(proc_rel.returncode, 0, proc_rel.stdout + proc_rel.stderr)
            self.assertEqual(Path(proc_rel.stdout.strip()).resolve(), rel_lib.resolve())

            # Also verify setup.py removes 'edge' and resolves relative TRAJECTDB_LIB_PATH from repo root.
            fake_sdk = fake_repo / "sdk" / "python"
            fake_sdk.mkdir(parents=True)
            fake_setup = fake_sdk / "setup.py"
            fake_setup.write_text((SDK_DIR / "setup.py").read_text(encoding="utf-8"), encoding="utf-8")
            fake_setuptools = types.ModuleType("setuptools")
            fake_setuptools.Distribution = type("Distribution", (), {"has_ext_modules": lambda self: False})
            fake_setuptools.setup = lambda **kwargs: None
            fake_cmd = types.ModuleType("setuptools.command")
            fake_bdist = types.ModuleType("setuptools.command.bdist_wheel")
            fake_bdist.bdist_wheel = type("bdist_wheel", (), {"get_tag": lambda self: ("py3", "none", "any")})
            fake_build_py = types.ModuleType("setuptools.command.build_py")
            fake_build_py.build_py = type("build_py", (), {"__init__": lambda self, *a, **k: None, "run": lambda self: None, "get_outputs": lambda self, **k: []})
            spec = importlib.util.spec_from_file_location("test_setup_r2", fake_setup)
            mod = importlib.util.module_from_spec(spec)
            stub_mods = {
                "setuptools": fake_setuptools,
                "setuptools.command": fake_cmd,
                "setuptools.command.bdist_wheel": fake_bdist,
                "setuptools.command.build_py": fake_build_py,
            }
            orig_cwd = os.getcwd()
            try:
                os.chdir(fake_cwd)
                with patch.dict(os.environ, {}, clear=False), patch.dict(sys.modules, stub_mods):
                    os.environ.pop("TRAJECTDB_LIB_PATH", None)
                    os.environ.pop("CARGO_TARGET_DIR", None)
                    spec.loader.exec_module(mod)
                    self.assertTrue(all(d.name != "edge" for d in mod._cargo_target_search_dirs(fake_repo)))
                    self.assertIsNone(mod._locate_prebuilt_native_lib(fake_repo))
                    os.environ["TRAJECTDB_LIB_PATH"] = f"custom_out/{lib_name}"
                    self.assertEqual(mod._locate_prebuilt_native_lib(fake_repo), rel_lib)
            finally:
                os.chdir(orig_cwd)

            # Refused checkout directory (world-writable) names folder + reason in TrajectEmbeddedError.
            if hasattr(os, "geteuid"):
                bad_repo = root / "world_writable_repo"
                bad_repo.mkdir()
                os.chmod(bad_repo, 0o777)
                (fake_site / "_trajectdb_build_meta.py").write_text(
                    f"SOURCE_REPO_ROOT = {str(bad_repo)!r}\nBUNDLED_LIB_NAME = None\n",
                    encoding="utf-8",
                )
                proc_refused = subprocess.run(
                    [
                        sys.executable,
                        "-c",
                        (
                            "import os\n"
                            "for k in ('LD_LIBRARY_PATH','DYLD_LIBRARY_PATH','DYLD_FALLBACK_LIBRARY_PATH'):\n"
                            "    os.environ.pop(k, None)\n"
                            "import trajectdb\n"
                            "trajectdb._native_library_names = lambda: ['libtrajectdb_nonexistent_test.so']\n"
                            "try:\n"
                            "    trajectdb._find_native_library()\n"
                            "except trajectdb.TrajectEmbeddedError as exc:\n"
                            "    print(exc)\n"
                        ),
                    ],
                    cwd=fake_cwd,
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertEqual(proc_refused.returncode, 0, proc_refused.stdout + proc_refused.stderr)
                self.assertIn(str(bad_repo), proc_refused.stdout)
                self.assertIn("world-writable", proc_refused.stdout)

    def test_ray_datasource_relative_path_and_non_regular_fifo(self):
        stream = _make_tdbdl1_stream(6, payload_ints=16)
        with tempfile.TemporaryDirectory() as tmp:
            dir_a = Path(tmp) / "dir_a"
            dir_b = Path(tmp) / "dir_b"
            dir_a.mkdir()
            dir_b.mkdir()
            file_a = dir_a / "stream.tdbdl1"
            file_a.write_bytes(stream)

            orig_cwd = os.getcwd()
            try:
                os.chdir(dir_a)
                tasks = dlp.TrajectDbRayDatasource(stream_path="stream.tdbdl1").get_read_tasks(2)
                os.chdir(dir_b)
                seqs = []
                for t in tasks:
                    for b in t():
                        seqs.append(b.batch_seq)
                        b.release()
                self.assertEqual(sorted(seqs), list(range(6)))
            finally:
                os.chdir(orig_cwd)

            if hasattr(os, "mkfifo"):
                fifo_path = Path(tmp) / "stream.fifo"
                os.mkfifo(fifo_path)

                def writer():
                    with open(fifo_path, "wb") as wf:
                        wf.write(stream)

                w_thr = threading.Thread(target=writer, daemon=True)
                w_thr.start()
                tasks_fifo = dlp.TrajectDbRayDatasource(stream_path=str(fifo_path)).get_read_tasks(2)
                w_thr.join(timeout=5.0)
                fifo_seqs = []
                for t in tasks_fifo:
                    for b in t():
                        fifo_seqs.append(b.batch_seq)
                        b.release()
                self.assertEqual(sorted(fifo_seqs), list(range(6)))

    def test_update_priorities_handles_2xx_and_raises_on_redirects_or_errors(self):
        redirect_target_hit = [False]
        mode = ["redirect"]

        class PrioHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                redirect_target_hit[0] = True
                body = b'{"updated":1}'
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                if length:
                    self.rfile.read(length)
                if self.path == "/target":
                    redirect_target_hit[0] = True
                if mode[0] == "redirect":
                    self.send_response(307)
                    self.send_header("Location", "/target")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if mode[0] == "400":
                    body = b'{"error":"bad request"}'
                    self.send_response(400)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if mode[0] == "503":
                    body = b'{"error":"unavailable"}'
                    self.send_response(503)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if mode[0] == "204":
                    self.send_response(204)
                    self.end_headers()
                    return
                if mode[0] == "empty200":
                    self.send_response(200)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if mode[0] == "text200":
                    body = b"accepted"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if mode[0] == "json_list":
                    body = b"[1, 2]"
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if mode[0] == "json_bool":
                    body = b"true"
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                body = b'{"ok":true,"updated":2}'
                if mode[0] == "json_tenant":
                    body = b'{"ok":true,"updated":2,"tenant_id":"default"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv, thr, url = _start_server(PrioHandler)
        try:
            ds = dlp.TrajectDbRlvrIterableDataset(
                endpoint=f"{url}/v1/rlvr/stream",
                priority_endpoint=f"{url}/v1/priorities",
            )
            mode[0] = "redirect"
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                ds.update_priorities([1, 2], [0.5, 1.5])
            self.assertEqual(ctx.exception.code, 307)
            self.assertFalse(redirect_target_hit[0])

            for err_code in ("400", "503"):
                mode[0] = err_code
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    ds.update_priorities([1, 2], [0.5, 1.5])
                self.assertEqual(ctx.exception.code, int(err_code))

            # A 2xx reply that does not name the updated tenant is never reported as success.
            for no_tenant in ("204", "empty200", "text200", "json_list", "json_bool", "json"):
                mode[0] = no_tenant
                with self.subTest(reply=no_tenant):
                    with self.assertRaisesRegex(ValueError, "no tenant_id"):
                        ds.update_priorities([1, 2], [0.5, 1.5])

            mode[0] = "json_tenant"
            self.assertEqual(
                ds.update_priorities([1, 2], [0.5, 1.5]),
                {"ok": True, "updated": 2, "tenant_id": "default"},
            )
        finally:
            _stop_server(srv, thr)

    def test_checkout_copy_finds_native_lib_with_and_without_relative_env(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            sdk_copy_dir = root / "sdk" / "python"
            other_cwd = root / "other_cwd"
            rel_dir = root / "target" / "release"
            custom_dir = root / "custom_out"
            sdk_copy_dir.mkdir(parents=True)
            other_cwd.mkdir()
            rel_dir.mkdir(parents=True)
            custom_dir.mkdir(parents=True)

            shutil.copyfile(SDK_DIR / "trajectdb.py", sdk_copy_dir / "trajectdb.py")
            (root / "Cargo.toml").write_text('[package]\nname = "trajectdb"\n', encoding="utf-8")
            lib_name = trajectdb._native_library_names()[0]
            release_lib = rel_dir / lib_name
            release_lib.write_bytes(b"fake_release_lib")
            custom_lib = custom_dir / lib_name
            custom_lib.write_bytes(b"fake_custom_lib")

            env = os.environ.copy()
            env["PYTHONPATH"] = str(sdk_copy_dir)
            for k in (
                "TRAJECTDB_LIB_PATH",
                "CARGO_TARGET_DIR",
                "LD_LIBRARY_PATH",
                "DYLD_LIBRARY_PATH",
                "DYLD_FALLBACK_LIBRARY_PATH",
            ):
                env.pop(k, None)

            # 1. Without TRAJECTDB_LIB_PATH: discovers <tmp>/target/release/<lib_name> via checkout Cargo.toml.
            proc_auto = subprocess.run(
                [sys.executable, "-c", "import trajectdb; print(trajectdb._find_native_library())"],
                cwd=other_cwd,
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(proc_auto.returncode, 0, proc_auto.stdout + proc_auto.stderr)
            self.assertEqual(Path(proc_auto.stdout.strip()).resolve(), release_lib.resolve())

            # 2. With relative TRAJECTDB_LIB_PATH: resolves against checkout root from another CWD.
            env_rel = env.copy()
            env_rel["TRAJECTDB_LIB_PATH"] = f"custom_out/{lib_name}"
            proc_rel = subprocess.run(
                [sys.executable, "-c", "import trajectdb; print(trajectdb._find_native_library())"],
                cwd=other_cwd,
                env=env_rel,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(proc_rel.returncode, 0, proc_rel.stdout + proc_rel.stderr)
            self.assertEqual(Path(proc_rel.stdout.strip()).resolve(), custom_lib.resolve())

    def test_atexit_outage_503_counts_failed_spans_and_notifies_callback_once(self):
        attempts = [0]
        lock = threading.Lock()

        class Always503Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                if length:
                    self.rfile.read(length)
                with lock:
                    attempts[0] += 1
                body = b'{"error":"service unavailable"}'
                self.send_response(503)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv, thr, url = _start_server(Always503Handler)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                out_file = Path(tmp) / "atexit_report.json"
                code = (
                    f"import json, sys; sys.path.insert(0, {str(SDK_DIR)!r}); import trajectdb\n"
                    f"out_path = {str(out_file)!r}\n"
                    "calls = []\n"
                    "def on_err(batch, exc):\n"
                    "    calls.append({'names': [s['name'] for s in batch], 'exc': type(exc).__name__})\n"
                    "    with open(out_path, 'w', encoding='utf-8') as f:\n"
                    "        json.dump({\n"
                    "            'call_count': len(calls),\n"
                    "            'calls': calls,\n"
                    "            'failed_spans': c.batch_processor.failed_spans,\n"
                    "            'open': not c.batch_processor._stop.is_set(),\n"
                    "        }, f)\n"
                    f"c = trajectdb.TrajectClient({url!r}, batch_export=True, batch_flush_secs=60.0, "
                    "max_retries=1, backoff_base_secs=0.05, on_export_error=on_err)\n"
                    "c.batch_processor.enqueue({'trace_id': 'a'*32, 'span_id': '1'*16, 'name': 'exit_503_a'})\n"
                    "c.batch_processor.enqueue({'trace_id': 'a'*32, 'span_id': '2'*16, 'name': 'exit_503_b'})\n"
                )
                t0 = time.monotonic()
                proc = subprocess.run(
                    [sys.executable, "-c", code], capture_output=True, text=True, timeout=20
                )
                elapsed = time.monotonic() - t0
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertGreaterEqual(elapsed, 4.5)
                self.assertTrue(out_file.is_file(), "on_export_error callback did not write output file")
                report = json.loads(out_file.read_text(encoding="utf-8"))
                self.assertEqual(report["call_count"], 1)
                self.assertEqual(report["calls"][0]["names"], ["exit_503_a", "exit_503_b"])
                self.assertEqual(report["failed_spans"], 2)
                self.assertTrue(report["open"])
                with lock:
                    self.assertGreaterEqual(attempts[0], 2)
        finally:
            _stop_server(srv, thr)

        # Direct in-process check: inflight + pending + overflow + queue are all collected once
        # outside the lock, processor stays open, and late completion of the inflight request
        # does not double-count or invoke on_export_error a second time.
        in_post = threading.Event()
        release_post = threading.Event()

        class Blocking503Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                if length:
                    self.rfile.read(length)
                in_post.set()
                release_post.wait(timeout=5.0)
                body = b'{"error":"down"}'
                self.send_response(503)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv2, thr2, url2 = _start_server(Blocking503Handler)
        cb_calls = []
        client2 = trajectdb.TrajectClient(
            url2,
            batch_export=True,
            batch_size=1,
            batch_flush_secs=60.0,
            max_retries=1,
            backoff_base_secs=0.05,
            on_export_error=lambda b, e: cb_calls.append(([s["name"] for s in b], e)),
        )
        try:
            bp = client2.batch_processor
            assert bp is not None
            bp.enqueue({"trace_id": "b" * 32, "span_id": "1" * 16, "name": "inflight_s"})
            self.assertTrue(in_post.wait(timeout=3.0))
            with bp._state_lock:
                bp._pending_batches.append(
                    ([{"trace_id": "b" * 32, "span_id": "2" * 16, "name": "pending_s"}], "k", None, 0, False)
                )
                bp._overflow_span = (
                    {"trace_id": "b" * 32, "span_id": "3" * 16, "name": "overflow_s"},
                    64,
                )
                bp._enqueued_seq += 2
            bp.enqueue({"trace_id": "b" * 32, "span_id": "4" * 16, "name": "queued_s"})

            bp._flush_on_exit(timeout=0.15)
            self.assertEqual(len(cb_calls), 1)
            self.assertEqual(cb_calls[0][0], ["inflight_s", "pending_s", "overflow_s", "queued_s"])
            self.assertEqual(bp.failed_spans, 4)
            self.assertFalse(bp._stop.is_set())

            release_post.set()
            time.sleep(0.2)
            self.assertEqual(len(cb_calls), 1)
            self.assertEqual(bp.failed_spans, 4)
        finally:
            release_post.set()
            client2.close(timeout=2.0)
            _stop_server(srv2, thr2)

    def test_torch_trajectory_dataset_limit_group_by_and_arrow_single_worker_unstable_order(self):
        base_rows = [[i, f"s{i}", "t1"] for i in range(6)]
        expected = sorted(f"s{i}" for i in range(6))

        class _FakeArrowCol:
            def __init__(self, vals):
                self._vals = vals

            def to_pylist(self):
                return list(self._vals)

        class _FakeArrowBatch:
            def __init__(self, cols, rows):
                self.schema = types.SimpleNamespace(names=cols)
                self.num_rows = len(rows)
                self._cols = [_FakeArrowCol([r[c] for r in rows]) for c in range(len(cols))]

            def column(self, idx):
                return self._cols[idx]

        class _FakeArrowReader:
            def __init__(self, batches):
                self._batches = batches

            def read_next_batch(self):
                raise StopIteration

            def __iter__(self):
                return iter(self._batches)

        class ShufflingClient:
            def __init__(self, *, return_arrow_reader=True):
                self.query_calls = 0
                self.arrow_calls = 0
                self._return_arrow_reader = return_arrow_reader

            def _permuted(self, step):
                # Rotate/reverse on each call so per-worker slicing would duplicate or drop rows.
                n = len(base_rows)
                shift = step % n
                rotated = base_rows[shift:] + base_rows[:shift]
                return list(reversed(rotated)) if step % 2 else rotated

            def query(self, sql):
                self.query_calls += 1
                return {
                    "columns": ["start_ns", "span_id", "trace_id"],
                    "rows": self._permuted(self.query_calls),
                }

            def query_arrow(self, sql, *, as_pyarrow=True):
                self.arrow_calls += 1
                if not self._return_arrow_reader:
                    return b"raw-ipc-bytes"
                rows = self._permuted(self.arrow_calls)
                return _FakeArrowReader([_FakeArrowBatch(["start_ns", "span_id", "trace_id"], rows)])

        current_info = [None]
        fake_torch = types.ModuleType("torch")
        fake_utils = types.ModuleType("torch.utils")
        fake_data = types.ModuleType("torch.utils.data")
        fake_data.get_worker_info = lambda: current_info[0]
        fake_torch.utils = fake_utils
        fake_utils.data = fake_data

        with patch.dict(
            sys.modules,
            {"torch": fake_torch, "torch.utils": fake_utils, "torch.utils.data": fake_data},
        ):
            for label, sql, use_arrow, arrow_reader in (
                ("LIMIT", "SELECT start_ns, span_id, trace_id FROM spans LIMIT 6", False, True),
                ("GROUP BY", "SELECT start_ns, span_id, trace_id FROM spans GROUP BY span_id", False, True),
                ("Arrow", "SELECT start_ns, span_id, trace_id FROM spans", True, True),
                ("Arrow fallback", "SELECT start_ns, span_id, trace_id FROM spans", True, False),
            ):
                with self.subTest(case=label):
                    cli = ShufflingClient(return_arrow_reader=arrow_reader)
                    ds = trajectdb.TorchTrajectoryDataset(cli, sql, use_arrow=use_arrow)
                    seen = []
                    per_worker_counts = []
                    for wid in range(3):
                        current_info[0] = types.SimpleNamespace(id=wid, num_workers=3, dataset=ds)
                        got = [r["span_id"] for r in ds]
                        per_worker_counts.append(len(got))
                        seen.extend(got)
                    self.assertEqual(per_worker_counts, [6, 0, 0])
                    self.assertEqual(sorted(seen), expected)
                    if use_arrow:
                        self.assertEqual(cli.arrow_calls, 1)
                        self.assertEqual(cli.query_calls, 0 if arrow_reader else 1)
                    else:
                        self.assertEqual(cli.query_calls, 1)
                        self.assertEqual(cli.arrow_calls, 0)

    def test_traced_generator_contextmanager_does_not_swallow_generator_exit(self):
        recorded = []
        client = trajectdb.TrajectClient("http://127.0.0.1:9", batch_export=False)
        client.ingest_span = lambda rec: recorded.append(dict(rec))

        @contextlib.contextmanager
        @client.trace_agent("cm_gen")
        def traced_cm():
            yield "resource"

        after_with = [False]

        def outer():
            with traced_cm() as res:
                yield res
            after_with[0] = True

        og = outer()
        self.assertEqual(next(og), "resource")
        og.close()
        self.assertFalse(after_with[0])
        self.assertEqual(len(recorded), 1)
        self.assertEqual(recorded[0]["status"], "OK")

        # Direct throw(GeneratorExit) re-raises GeneratorExit when inner.close() returns None.
        @client.trace_agent("plain_gen")
        def plain_gen():
            yield "x"

        pg = plain_gen()
        self.assertEqual(next(pg), "x")
        with self.assertRaises(GeneratorExit):
            pg.throw(GeneratorExit)

    def test_batch_processor_flush_none_waits_without_timeout(self):
        class SlowOkHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                if length:
                    self.rfile.read(length)
                time.sleep(0.2)
                body = b'{"ingested":1}'
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv, thr, url = _start_server(SlowOkHandler)
        client = trajectdb.TrajectClient(
            url, max_retries=0, batch_export=True, batch_flush_secs=60.0
        )
        try:
            bp = client.batch_processor
            assert bp is not None
            bp.enqueue({"trace_id": "c" * 32, "span_id": "1" * 16, "name": "flush_none_span"})
            self.assertTrue(bp.flush(None))
            self.assertEqual(bp.exported_spans, 1)
        finally:
            client.close(timeout=2.0)
            _stop_server(srv, thr)

    def test_ray_datasource_ring_paths_preserves_parent_traversal_check(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            dir_a = root / "dir_a"
            dir_b = root / "dir_b"
            dir_a.mkdir()
            dir_b.mkdir()
            orig_cwd = os.getcwd()
            try:
                os.chdir(dir_a)
                for bad_path in ("../escape.ring", f"{dir_a}/../escape.ring"):
                    tasks = dlp.TrajectDbRayDatasource(ring_paths=[bad_path]).get_read_tasks(1)
                    self.assertEqual(len(tasks), 1)
                    with self.assertRaises(PermissionError):
                        list(tasks[0]())

                # Relative ring path without '..' is anchored to CWD at get_read_tasks() time.
                tasks_rel = dlp.TrajectDbRayDatasource(ring_paths=["local.ring"]).get_read_tasks(1)
                os.chdir(dir_b)
                seen_paths = []

                class _FakeLoader:
                    def __init__(self, p, **kw):
                        seen_paths.append(p)

                    def __enter__(self):
                        return self

                    def __exit__(self, *a):
                        return False

                    def __iter__(self):
                        return iter(())

                    def stats(self):
                        return types.SimpleNamespace(read_seq=0)

                with patch.object(dlp, "TrajectDataLoader", _FakeLoader):
                    list(tasks_rel[0]())
                self.assertEqual(seen_paths, [os.path.join(str(dir_a), "local.ring")])
            finally:
                os.chdir(orig_cwd)

    def test_rlvr_multirank_joined_file_reads_from_start_and_rejects_midfile_resume(self):
        def make_frame(rank: int, seq: int) -> bytes:
            raw = struct.pack("<4q", rank, seq, rank * 10 + seq, 99)
            return dlp.encode_dlpack_stream_frame(
                [("tokens", dlp.DLDataType(dlp.KDL_INT, 64, 1), (4,), raw)],
                epoch=0,
                rank=rank,
                world_size=2,
                batch_seq=seq,
                flags=dlp.TDBDL1_FLAG_CRC32C,
            )

        r0_frames = [make_frame(0, seq) for seq in range(4)]
        r1_frames = [make_frame(1, seq) for seq in range(4)]
        concatenated = b"".join(r0_frames + r1_frames)
        interleaved = b"".join(f for pair in zip(r0_frames, r1_frames) for f in pair)

        expected_concat = [(0, s) for s in range(4)] + [(1, s) for s in range(4)]
        expected_inter = [(r, s) for s in range(4) for r in (0, 1)]

        with tempfile.TemporaryDirectory() as tmp:
            for name, payload, expected, stop_after in (
                ("concatenated", concatenated, expected_concat, 5),
                ("concatenated_early", concatenated, expected_concat, 2),
                ("interleaved", interleaved, expected_inter, 3),
            ):
                with self.subTest(layout=name):
                    path = Path(tmp) / f"{name}.tdbdl1"
                    path.write_bytes(payload)

                    # Reading from the start yields every frame exactly once.
                    ds_full = dlp.TrajectDbRlvrIterableDataset(endpoint=str(path))
                    got_full = []
                    for batch in ds_full:
                        got_full.append((batch.rank, batch.batch_seq))
                        batch.release()
                    self.assertEqual(got_full, expected)

                    # Stopping mid-way, saving/loading state, and resuming raises ValueError.
                    ds_partial = dlp.TrajectDbRlvrIterableDataset(endpoint=str(path))
                    got_partial = []
                    for batch in ds_partial:
                        got_partial.append((batch.rank, batch.batch_seq))
                        batch.release()
                        if len(got_partial) == stop_after:
                            break
                    self.assertEqual(len(got_partial), stop_after)
                    state = ds_partial.state_dict()

                    ds_resumed = dlp.TrajectDbRlvrIterableDataset(endpoint=str(path))
                    ds_resumed.load_state_dict(state)
                    with self.assertRaises(ValueError) as ctx:
                        for batch in ds_resumed:
                            batch.release()
                    self.assertIn("multiple ranks", str(ctx.exception))

            # Single-rank file read with world_size=1 still resumes mid-file cleanly.
            single_path = Path(tmp) / "rank0_only.tdbdl1"
            single_path.write_bytes(b"".join(r0_frames))
            ds_s1 = dlp.TrajectDbRlvrIterableDataset(endpoint=str(single_path))
            first_half = []
            for batch in ds_s1:
                first_half.append((batch.rank, batch.batch_seq))
                batch.release()
                if len(first_half) == 2:
                    break
            ds_s2 = dlp.TrajectDbRlvrIterableDataset(endpoint=str(single_path))
            ds_s2.load_state_dict(ds_s1.state_dict())
            second_half = []
            for batch in ds_s2:
                second_half.append((batch.rank, batch.batch_seq))
                batch.release()
            self.assertEqual(first_half + second_half, [(0, 0), (0, 1), (0, 2), (0, 3)])

    def test_atexit_user_close_registered_before_client_flushes_all_spans_beyond_5s(self):
        received = []
        lock = threading.Lock()

        class SlowPerSpanHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length) if length else b"{}"
                time.sleep(0.5)
                data = json.loads(raw.decode("utf-8"))
                with lock:
                    received.extend(s["name"] for s in data.get("spans", []))
                body = b'{"ingested":1}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv, thr, url = _start_server(SlowPerSpanHandler)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                out_file = Path(tmp) / "close_report.json"
                err_file = Path(tmp) / "export_error.json"
                code = (
                    f"import atexit, json, sys; sys.path.insert(0, {str(SDK_DIR)!r})\n"
                    "import trajectdb\n"
                    f"out_path = {str(out_file)!r}\n"
                    f"err_path = {str(err_file)!r}\n"
                    "client = None\n"
                    "bp = None\n"
                    "def _on_err(batch, exc):\n"
                    "    with open(err_path, 'w', encoding='utf-8') as f:\n"
                    "        json.dump({'count': len(batch), 'exc': type(exc).__name__}, f)\n"
                    "def _cleanup():\n"
                    "    if client is not None:\n"
                    "        client.close(timeout=60)\n"
                    "        with open(out_path, 'w', encoding='utf-8') as f:\n"
                    "            json.dump({\n"
                    "                'exported_spans': bp.exported_spans,\n"
                    "                'failed_spans': client.failed_spans,\n"
                    "                'bp_failed_spans': bp.failed_spans,\n"
                    "            }, f)\n"
                    "atexit.register(_cleanup)\n"
                    f"client = trajectdb.TrajectClient({url!r}, batch_export=True, batch_size=1, "
                    "batch_flush_secs=60.0, max_retries=0, on_export_error=_on_err)\n"
                    "bp = client.batch_processor\n"
                    "for i in range(14):\n"
                    "    bp.enqueue({'trace_id': 'e' * 32, 'span_id': f'{i:016x}', 'name': f'slow_{i}'})\n"
                )
                t0 = time.monotonic()
                proc = subprocess.run(
                    [sys.executable, "-c", code], capture_output=True, text=True, timeout=30
                )
                elapsed = time.monotonic() - t0
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertGreaterEqual(elapsed, 6.5)
                self.assertTrue(out_file.is_file(), "registered close(timeout=60) did not run")
                self.assertFalse(err_file.exists(), "on_export_error must not fire when close() sends all spans")
                report = json.loads(out_file.read_text(encoding="utf-8"))
                self.assertEqual(report["exported_spans"], 14)
                self.assertEqual(report["failed_spans"], 0)
                self.assertEqual(report["bp_failed_spans"], 0)
                with lock:
                    self.assertEqual(received, [f"slow_{i}" for i in range(14)])
        finally:
            _stop_server(srv, thr)

    def test_direct_url_repo_roots_requires_dir_info_checkout_layout(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 1. Wheel installed from <root>/sub/trajectdb.whl has archive_info, not dir_info: must be ignored.
            (root / "Cargo.toml").write_text('[package]\nname = "trajectdb"\n', encoding="utf-8")
            sub = root / "sub"
            sub.mkdir()
            whl = sub / "trajectdb-1.13.2-py3-none-any.whl"
            whl.write_bytes(b"PK\x05\x06" + b"\x00" * 18)

            class _FakeDist:
                def __init__(self, payload: dict):
                    self._payload = payload

                def read_text(self, name: str):
                    return json.dumps(self._payload) if name == "direct_url.json" else None

            import importlib.metadata as _im

            with patch.object(
                _im,
                "distribution",
                return_value=_FakeDist({"url": whl.as_uri(), "archive_info": {"hash": "sha256=00"}}),
            ):
                self.assertEqual(trajectdb._direct_url_repo_roots(), [])

            # 2. dir_info pointing to a directory NOT under <root>/sdk/python must be ignored.
            other_dir = root / "other" / "pkg"
            other_dir.mkdir(parents=True)
            with patch.object(
                _im,
                "distribution",
                return_value=_FakeDist({"url": other_dir.as_uri(), "dir_info": {"editable": False}}),
            ):
                self.assertEqual(trajectdb._direct_url_repo_roots(), [])

            # 3. dir_info under <root>/sdk/python with non-trajectdb Cargo.toml must be ignored.
            wrong_root = root / "wrong_proj"
            wrong_sdk = wrong_root / "sdk" / "python"
            wrong_sdk.mkdir(parents=True)
            (wrong_root / "Cargo.toml").write_text('[package]\nname = "other_crate"\n', encoding="utf-8")
            with patch.object(
                _im,
                "distribution",
                return_value=_FakeDist({"url": wrong_sdk.as_uri(), "dir_info": {"editable": True}}),
            ):
                self.assertEqual(trajectdb._direct_url_repo_roots(), [])

            # 4. Valid <root>/sdk/python dir_info with trajectdb Cargo.toml is accepted,
            #    and candidate search dirs include only target/{release,debug}, never root itself.
            good_root = root / "good_checkout"
            good_sdk = good_root / "sdk" / "python"
            good_sdk.mkdir(parents=True)
            (good_root / "Cargo.toml").write_text('[package]\nname = "trajectdb"\n', encoding="utf-8")
            (good_root / "target" / "release").mkdir(parents=True)
            with patch.object(
                _im,
                "distribution",
                return_value=_FakeDist({"url": good_sdk.as_uri(), "dir_info": {"editable": False}}),
            ):
                roots = trajectdb._direct_url_repo_roots()
                self.assertEqual(roots, [os.path.abspath(str(good_root))])
                cands = trajectdb._candidate_native_search_dirs()
                self.assertIn(os.path.abspath(str(good_root / "target" / "release")), cands)
                self.assertNotIn(os.path.abspath(str(good_root)), cands)

    def test_server_reported_ambiguous_write_and_retried_delete(self):
        # 1. HTTP 500 with SQLSTATE 40003 / outcome_unknown=true raises AmbiguousWriteError.
        class Sqlstate40003Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                if length:
                    self.rfile.read(length)
                body = b'{"error":"SQLSTATE 40003: propose outcome unknown","outcome_unknown":true,"retryable":false}'
                self.send_response(500)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv, thr, url = _start_server(Sqlstate40003Handler)
        cli = trajectdb.TrajectClient(url, max_retries=2, backoff_base_secs=0.01)
        try:
            with self.assertRaises(trajectdb.AmbiguousWriteError) as ctx:
                cli.query("UPDATE t SET x = 1")
            self.assertEqual(ctx.exception.status, 500)
        finally:
            cli.close()
            _stop_server(srv, thr)

        # 2. Nested shard error with SQLSTATE 40003 raises AmbiguousWriteError.
        class NestedShardHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                if length:
                    self.rfile.read(length)
                body = b'{"error":"shard_insert_failure","shards":[{"shard":1,"error":"SQLSTATE 40003: unknown"}]}'
                self.send_response(500)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv, thr, url = _start_server(NestedShardHandler)
        cli = trajectdb.TrajectClient(url, max_retries=0)
        try:
            with self.assertRaises(trajectdb.AmbiguousWriteError) as ctx:
                cli.query("INSERT INTO t VALUES (1)")
            self.assertEqual(ctx.exception.status, 500)
        finally:
            cli.close()
            _stop_server(srv, thr)

        # 3. 503 with ambiguous=true followed by 503 with ambiguous=false retains AmbiguousWriteError.
        calls_503 = [0]

        class Latch503Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                if length:
                    self.rfile.read(length)
                calls_503[0] += 1
                body = (
                    b'{"error":"wal fsync failed","ambiguous":true}'
                    if calls_503[0] == 1
                    else b'{"error":"wal latched","ambiguous":false}'
                )
                self.send_response(503)
                self.send_header("Content-Type", "application/json")
                self.send_header("Retry-After", "0")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv, thr, url = _start_server(Latch503Handler)
        cli = trajectdb.TrajectClient(url, max_retries=2, backoff_base_secs=0.01)
        try:
            with self.assertRaises(trajectdb.AmbiguousWriteError) as ctx:
                cli.ingest_otlp_json({"resourceSpans": []})
            self.assertEqual(ctx.exception.status, 503)
            self.assertEqual(calls_503[0], 3)
        finally:
            cli.close()
            _stop_server(srv, thr)

        # 4. Retried DELETE returning 404 after lost reply raises AmbiguousWriteError(404).
        del_calls = [0]

        class LostReplyDeleteHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_DELETE(self):
                del_calls[0] += 1
                if del_calls[0] == 1:
                    self.close_connection = True
                    return
                body = b'{"error":"source not found"}'
                self.send_response(404)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv, thr, url = _start_server(LostReplyDeleteHandler)
        cli = trajectdb.TrajectClient(url, max_retries=2, backoff_base_secs=0.01)
        try:
            with self.assertRaises(trajectdb.AmbiguousWriteError) as ctx:
                cli.drop_stream_source("src-lost")
            self.assertEqual(ctx.exception.status, 404)
            self.assertEqual(del_calls[0], 2)
        finally:
            cli.close()
            _stop_server(srv, thr)

        # 5. Direct 404 on attempt 1 still raises TrajectHttpError(404); exhausted lost-reply DELETE raises AmbiguousWriteError.
        class Direct404Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_DELETE(self):
                body = b'{"error":"not found"}'
                self.send_response(404)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv, thr, url = _start_server(Direct404Handler)
        cli = trajectdb.TrajectClient(url, max_retries=2, backoff_base_secs=0.01)
        try:
            with self.assertRaises(trajectdb.TrajectHttpError) as ctx:
                cli.drop_cdc_sink("missing-sink")
            self.assertEqual(ctx.exception.status, 404)
        finally:
            cli.close()
            _stop_server(srv, thr)

        class AlwaysCloseDeleteHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_DELETE(self):
                self.close_connection = True

        srv, thr, url = _start_server(AlwaysCloseDeleteHandler)
        cli = trajectdb.TrajectClient(url, max_retries=1, backoff_base_secs=0.01)
        try:
            with self.assertRaises(trajectdb.AmbiguousWriteError):
                cli.drop_cdc_sink("lost-sink")
        finally:
            cli.close()
            _stop_server(srv, thr)

    @unittest.skipUnless(hasattr(os, "fork"), "requires POSIX fork")
    def test_embedded_handle_inherited_across_fork_does_not_hang_on_exit(self):
        try:
            lib_path = trajectdb._find_native_library()
        except FileNotFoundError as exc:
            if os.environ.get("TRAJECTDB_LIB_PATH") or os.environ.get("TRAJECTDB_REQUIRE_NATIVE") == "1":
                raise
            self.skipTest(f"native library not built: {exc}")
        except RuntimeError as exc:
            msg = str(exc).lower()
            if (
                not os.environ.get("TRAJECTDB_LIB_PATH")
                and os.environ.get("TRAJECTDB_REQUIRE_NATIVE") != "1"
                and ("could not find" in msg or "not found" in msg or "libtrajectdb" in msg)
            ):
                self.skipTest(f"native library not built: {exc}")
            raise
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "fork_safe.tdb")
            script = (
                f"import os, sys; sys.path.insert(0, {str(SDK_DIR)!r})\n"
                "import trajectdb\n"
                f"with trajectdb.open({db_path!r}, lib_path={lib_path!r}) as db:\n"
                "    db.ingest_span({'trace_id': '1'*32, 'span_id': '2'*16, 'name': 'parent_before'})\n"
                "    pid = os.fork()\n"
                "    if pid == 0:\n"
                "        try:\n"
                "            db.query('SELECT count() FROM spans')\n"
                "            os._exit(99)\n"
                "        except trajectdb.TrajectEmbeddedError:\n"
                "            pass\n"
                "        sys.exit(0)\n"
                "    _, status = os.waitpid(pid, 0)\n"
                "    assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, f'child status={status}'\n"
                "    db.ingest_span({'trace_id': '1'*32, 'span_id': '3'*16, 'name': 'parent_after'})\n"
                f"with trajectdb.open({db_path!r}, lib_path={lib_path!r}) as db2:\n"
                "    res = db2.query('SELECT count() AS n FROM spans')\n"
                "    row0 = res['rows'][0]\n"
                "    cnt = row0['n'] if isinstance(row0, dict) else row0[0]\n"
                "    assert cnt == 2, res\n"
            )
            proc = subprocess.run(
                [sys.executable, "-c", script],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_rlvr_and_ray_http_retry_503_and_private_ca_mtls(self):
        stream_bytes = _make_tdbdl1_stream(2, rank=0, world_size=1)

        # 1. 503 + Retry-After retries the GET stream; the priority POST retries only with a key.
        get_calls = [0]
        post_calls = [0]
        seen_auth: List[Optional[str]] = []

        class BusyRlvrHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                get_calls[0] += 1
                seen_auth.append(self.headers.get("Authorization"))
                if get_calls[0] == 1:
                    body = b'{"error":"governor busy"}'
                    self.send_response(503)
                    self.send_header("Retry-After", "0.02")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("X-TrajectDB-Has-More", "false")
                self.send_header("Content-Length", str(len(stream_bytes)))
                self.end_headers()
                self.wfile.write(stream_bytes)

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                if length:
                    self.rfile.read(length)
                post_calls[0] += 1
                if post_calls[0] == 1:
                    body = b'{"error":"busy"}'
                    self.send_response(503)
                    self.send_header("Retry-After", "0.02")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                body = b'{"updated_count":2,"tenant_id":"default"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv, thr, url = _start_server(BusyRlvrHandler)
        cli = trajectdb.TrajectClient(url, api_key="rlvr-secret-token", max_retries=2, backoff_base_secs=0.01)
        try:
            ds = dlp.TrajectDbRlvrIterableDataset(
                endpoint=f"{url}/api/v1/training/grpo/stream",
                client=cli,
            )
            batches = list(ds)
            self.assertEqual(len(batches), 2)
            for b in batches:
                b.release()
            self.assertEqual(get_calls[0], 2)
            self.assertEqual(seen_auth, ["Bearer rlvr-secret-token", "Bearer rlvr-secret-token"])

            with self.assertRaises(urllib.error.HTTPError) as ctx:
                ds.update_priorities([10, 20], [1.5, 2.5])
            self.assertEqual(ctx.exception.code, 503)
            self.assertEqual(post_calls[0], 1)

            post_calls[0] = 0
            prio_res = ds.update_priorities([10, 20], [1.5, 2.5], idempotency_key="prio-step-1")
            self.assertEqual(prio_res["updated_count"], 2)
            self.assertEqual(post_calls[0], 2)
        finally:
            cli.close()
            _stop_server(srv, thr)

    def test_rlvr_and_ray_private_ca_mtls_and_pickled_task(self):
        if shutil.which("openssl") is None:
            self.skipTest("openssl binary not found")
        stream_bytes = _make_tdbdl1_stream(2, rank=0, world_size=1)
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            ca_key = tdir / "ca.key"
            ca_crt = tdir / "ca.crt"
            srv_key = tdir / "srv.key"
            srv_csr = tdir / "srv.csr"
            srv_crt = tdir / "srv.crt"
            srv_ext = tdir / "srv.ext"
            cli_key = tdir / "cli.key"
            cli_csr = tdir / "cli.csr"
            cli_crt = tdir / "cli.crt"
            srv_ext.write_text("subjectAltName=IP:127.0.0.1,DNS:localhost\n", encoding="utf-8")

            cmds = [
                ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                 "-subj", "/CN=TestCA", "-keyout", str(ca_key), "-out", str(ca_crt)],
                ["openssl", "req", "-newkey", "rsa:2048", "-nodes",
                 "-subj", "/CN=127.0.0.1", "-keyout", str(srv_key), "-out", str(srv_csr)],
                ["openssl", "x509", "-req", "-in", str(srv_csr), "-CA", str(ca_crt), "-CAkey", str(ca_key),
                 "-CAcreateserial", "-out", str(srv_crt), "-days", "1", "-extfile", str(srv_ext)],
                ["openssl", "req", "-newkey", "rsa:2048", "-nodes",
                 "-subj", "/CN=TestClient", "-keyout", str(cli_key), "-out", str(cli_csr)],
                ["openssl", "x509", "-req", "-in", str(cli_csr), "-CA", str(ca_crt), "-CAkey", str(ca_key),
                 "-CAcreateserial", "-out", str(cli_crt), "-days", "1"],
            ]
            for cmd in cmds:
                subprocess.run(cmd, check=True, capture_output=True)

            class TlsRlvrHandler(http.server.BaseHTTPRequestHandler):
                def log_message(self, *args):
                    pass

                def do_GET(self):
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("X-TrajectDB-Has-More", "false")
                    self.send_header("Content-Length", str(len(stream_bytes)))
                    self.end_headers()
                    self.wfile.write(stream_bytes)

            tls_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), TlsRlvrHandler)
            srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            srv_ctx.load_cert_chain(certfile=str(srv_crt), keyfile=str(srv_key))
            srv_ctx.load_verify_locations(cafile=str(ca_crt))
            srv_ctx.verify_mode = ssl.CERT_REQUIRED
            tls_srv.socket = srv_ctx.wrap_socket(tls_srv.socket, server_side=True)
            tls_thr = threading.Thread(target=tls_srv.serve_forever, daemon=True)
            tls_thr.start()
            https_url = f"https://127.0.0.1:{tls_srv.server_address[1]}/api/v1/training/grpo/stream"
            try:
                # Without ca_cert, untrusted self-signed cert fails verification.
                ds_untrusted = dlp.TrajectDbRlvrIterableDataset(endpoint=https_url, max_retries=0)
                with self.assertRaises(urllib.error.URLError):
                    list(ds_untrusted)

                # Direct ca_cert + client_cert + client_key verifies mTLS cleanly.
                ds_mtls = dlp.TrajectDbRlvrIterableDataset(
                    endpoint=https_url,
                    ca_cert=str(ca_crt),
                    client_cert=str(cli_crt),
                    client_key=str(cli_key),
                )
                mtls_batches = list(ds_mtls)
                self.assertEqual(len(mtls_batches), 2)
                for b in mtls_batches:
                    b.release()

                # TrajectDbRayDatasource forwarding TrajectClient TLS config verifies mTLS cleanly.
                tls_cli = trajectdb.TrajectClient(
                    f"https://127.0.0.1:{tls_srv.server_address[1]}",
                    ca_cert=str(ca_crt),
                    client_cert=str(cli_crt),
                    client_key=str(cli_key),
                )
                try:
                    ray_ds = dlp.TrajectDbRayDatasource(endpoint=https_url, client=tls_cli)
                    tasks = ray_ds.get_read_tasks(1)
                    # Round-trip both datasource and RayReadTask through pickle to prove
                    # worker serialization preserves mTLS trust policy without live client/locks.
                    pickled_task = pickle.loads(pickle.dumps(tasks[0]))
                    ray_batches = list(pickled_task())
                    self.assertEqual(len(ray_batches), 2)
                    for b in ray_batches:
                        b.release()
                    pickled_ray = pickle.loads(pickle.dumps(ray_ds))
                    ray_batches2 = list(pickled_ray.get_read_tasks(1)[0]())
                    self.assertEqual(len(ray_batches2), 2)
                    for b in ray_batches2:
                        b.release()
                finally:
                    tls_cli.close()
            finally:
                _stop_server(tls_srv, tls_thr)

    def test_replay_cassette_player_raises_on_failed_tool_call(self):
        plan = {
            "remaining_cassettes": [
                {
                    "tool_name": "fetch",
                    "status": "ERROR",
                    "result": "",
                    "status_message": "TimeoutError: upstream timed out",
                },
                {
                    "tool_name": "fetch",
                    "status": "ERROR",
                    "result": "",
                },
                {
                    "tool_name": "fetch",
                    "status": "OK",
                    "result": '{"ok":true}',
                },
            ]
        }
        player = trajectdb.ReplayCassettePlayer(plan)
        with self.assertRaises(trajectdb.ReplayToolError) as ctx1:
            player.play_tool("fetch")
        self.assertEqual(ctx1.exception.tool_name, "fetch")
        self.assertEqual(ctx1.exception.status, "ERROR")
        self.assertIn("upstream timed out", str(ctx1.exception))

        # Cassette with ERROR status and no status_message must still raise ReplayToolError.
        with self.assertRaises(trajectdb.ReplayToolError) as ctx2:
            player.play_tool("fetch")
        self.assertEqual(ctx2.exception.status, "ERROR")

        # Subsequent retry cassette succeeds cleanly.
        self.assertEqual(player.play_tool("fetch"), '{"ok":true}')

    def test_sql_read_only_classifier_handles_cte_explain_analyze_and_atql(self):
        for ro_sql in (
            "SELECT 1",
            "/* comment */ -- line\n WITH t AS (SELECT 1 AS a) SELECT a FROM t",
            "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r WHERE n < 3) SELECT * FROM r",
            "WITH x AS (SELECT 'INSERT' AS verb) SELECT verb FROM x",
            "(SELECT 1) UNION ALL (SELECT 2) ORDER BY 1 LIMIT 5",
            "MINE GRPO GROUPS FROM spans",
            "RECALL MEMORY 'user pref'",
            "HYBRID SEARCH 'agent loop'",
            "STATS",
            "EXPLAIN INSERT INTO t VALUES (1)",
            "EXPLAIN ANALYZE SELECT 1",
            "EXPLAIN (ANALYZE, FORMAT JSON) SELECT 1",
            "EXPLAIN ANALYZE WITH t AS (SELECT 1) SELECT * FROM t",
            "SELECT 1; ",
        ):
            self.assertTrue(trajectdb._is_read_only_sql({"query": ro_sql}), f"expected read-only: {ro_sql}")

        for mut_sql in (
            "INSERT INTO t VALUES (1)",
            "EXPLAIN ANALYZE INSERT INTO t VALUES (1)",
            "EXPLAIN (FORMAT JSON, ANALYZE) DELETE FROM t",
            "EXPLAIN ANALYZE WITH x AS (SELECT 1) INSERT INTO t SELECT * FROM x",
            "WITH d AS (DELETE FROM t RETURNING *) SELECT * FROM d",
            "WITH x AS (SELECT 1) UPDATE t SET a = 1",
            "SELECT 1; INSERT INTO t VALUES (1)",
            "ANALYZE TABLE spans",
            "/* unterminated comment SELECT 1",
        ):
            self.assertFalse(trajectdb._is_read_only_sql({"query": mut_sql}), f"expected mutating: {mut_sql}")

        class DropAfterReadHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(length)
                self.close_connection = True

        srv, thr, url = _start_server(DropAfterReadHandler)
        client = trajectdb.TrajectClient(url, max_retries=0, timeout=2.0)
        try:
            with self.assertRaises(trajectdb.AmbiguousWriteError):
                client.query("EXPLAIN ANALYZE INSERT INTO t VALUES (1)")
            with self.assertRaises(Exception) as ctx:
                client.query("WITH x AS (SELECT 1 AS a) SELECT a FROM x")
            self.assertNotIsInstance(ctx.exception, trajectdb.AmbiguousWriteError)
        finally:
            client.close()
            _stop_server(srv, thr)

    def test_shm_memoryview_derived_views_pin_slot_lease_and_close_fd_cleanly(self):
        with tempfile.TemporaryDirectory() as tmp:
            ring_path = os.path.join(tmp, "pin_test.shm")
            writer = _TestShmRingWriter(ring_path, slot_count=4, slot_stride=1024)
            expected = [101, 202, 303, 404]
            writer.push_int64_batch(expected)

            reader = dlp.ShmRingReader(ring_path)
            batch = reader.pop_batch(timeout_s=1.0)
            self.assertIsNotNone(batch)
            assert batch is not None

            casted = batch["tokens"].memoryview().cast("q")
            sliced = batch["tokens"].memoryview()[:8]
            batch.release()
            del batch
            gc.collect()

            # Slot 0 must remain leased while derived views exist (read_seq still 0).
            self.assertEqual(reader.stats().read_seq, 0)
            self.assertEqual(list(casted), expected)
            self.assertEqual(struct.unpack("<q", sliced)[0], expected[0])

            # Releasing casted leaves sliced holding the lease.
            casted.release()
            del casted
            gc.collect()
            self.assertEqual(reader.stats().read_seq, 0)

            # Request close while sliced is still pinned; mapping stays alive until sliced frees.
            reader.close()
            self.assertEqual(struct.unpack("<q", sliced)[0], expected[0])
            self.assertGreaterEqual(reader._fd, 0)
            # Not even closing the mmap directly may unmap memory under a live derived view.
            with self.assertRaises(BufferError):
                reader._mm.close()
            self.assertEqual(struct.unpack("<q", sliced)[0], expected[0])

            # Releasing the last derived view retires slot 0 and closes both mmap and fd cleanly.
            sliced.release()
            del sliced
            gc.collect()
            self.assertEqual(writer.read_seq(), 1)
            self.assertIsNone(reader._mm)
            self.assertEqual(reader._fd, -1)

    def test_shm_memoryview_stays_readable_during_interpreter_exit(self):
        with tempfile.TemporaryDirectory() as tmp:
            ring_path = os.path.join(tmp, "exit.shm")
            _TestShmRingWriter(ring_path, slot_count=4, slot_stride=1024).push_int64_batch([7, 8])
            script = (
                "import atexit, sys\n"
                f"sys.path.insert(0, {str(SDK_DIR)!r})\n"
                "views = []\n"
                "atexit.register(lambda: print('at exit', views[0].cast('q').tolist(), flush=True))\n"
                "import trajectdb_dlpack as dlp\n"
                f"reader = dlp.ShmRingReader({ring_path!r})\n"
                "batch = reader.pop_batch(timeout_s=1.0)\n"
                "views.append(batch['tokens'].memoryview())\n"
                "batch.release()\n"
                "reader.close()\n"
            )
            proc = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=30)
            self.assertEqual((proc.returncode, proc.stdout), (0, "at exit [7, 8]\n"), proc.stderr)

    def test_grain_and_ray_ring_drain_preserve_batches_on_timeout_and_cache_read_tasks(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Case 1: open ring (producer pauses without closing) preserves drained batches.
            open_ring = os.path.join(tmp, "open_ring.shm")
            w_open = _TestShmRingWriter(open_ring, slot_count=16, slot_stride=1024)
            for i in range(6):
                w_open.push_int64_batch([i, i + 10, i + 20, i + 30])
            grain = dlp.TrajectDbGrainSource(ring_path=open_ring, timeout_s=0.05)
            self.assertEqual(len(grain), 6)
            self.assertEqual(grain[0]["tokens"].read_flat(), (0, 10, 20, 30))
            self.assertEqual(grain[5]["tokens"].read_flat(), (5, 15, 25, 35))

            # Empty open ring still raises TimeoutError without moving read_seq.
            empty_ring = os.path.join(tmp, "empty_ring.shm")
            w_empty = _TestShmRingWriter(empty_ring, slot_count=4, slot_stride=1024)
            with self.assertRaises(TimeoutError):
                dlp.TrajectDbGrainSource(ring_path=empty_ring, timeout_s=0.03)
            self.assertEqual(w_empty.read_seq(), 0)

            # Byte cap bounds drain and leaves remaining slots unretired in the ring.
            capped_ring = os.path.join(tmp, "capped_ring.shm")
            w_cap = _TestShmRingWriter(capped_ring, slot_count=16, slot_stride=1024)
            for i in range(8):
                w_cap.push_int64_batch([i] * 8)
            w_cap.close_producer()
            capped_grain = dlp.TrajectDbGrainSource(
                ring_path=capped_ring, timeout_s=0.2, max_drain_bytes=500
            )
            self.assertGreaterEqual(len(capped_grain), 1)
            self.assertLess(len(capped_grain), 8)
            self.assertEqual(w_cap.read_seq(), len(capped_grain))

            # Case 2: Ray single-ring fan-out caches snapshot so repeated get_read_tasks() works.
            closed_ring = os.path.join(tmp, "closed_ring.shm")
            w_closed = _TestShmRingWriter(closed_ring, slot_count=16, slot_stride=1024)
            for i in range(6):
                w_closed.push_int64_batch([i * 100 + j for j in range(4)])
            w_closed.close_producer()

            ray_ds = dlp.TrajectDbRayDatasource(ring_paths=closed_ring, timeout_s=0.2)
            tasks_first = ray_ds.get_read_tasks(3)
            tasks_second = ray_ds.get_read_tasks(3)
            self.assertEqual(sum(t.metadata["num_blocks"] for t in tasks_first), 6)
            self.assertEqual(sum(t.metadata["num_blocks"] for t in tasks_second), 6)
            seqs_first = sorted(b.batch_seq for t in tasks_first for b in t())
            seqs_second = sorted(b.batch_seq for t in tasks_second for b in t())
            self.assertEqual(seqs_first, list(range(6)))
            self.assertEqual(seqs_second, list(range(6)))

    def test_rlvr_multiring_resume_tracks_per_ring_sequence_position(self):
        with tempfile.TemporaryDirectory() as tmp:
            ring_a = os.path.join(tmp, "ring_a.shm")
            ring_b = os.path.join(tmp, "ring_b.shm")
            wa = _TestShmRingWriter(ring_a, slot_count=16, slot_stride=1024)
            wb = _TestShmRingWriter(ring_b, slot_count=16, slot_stride=1024)
            for i in range(10):
                wa.push_int64_batch([1000 + i, i])
                wb.push_int64_batch([2000 + i, i])
            wa.close_producer()
            wb.close_producer()

            ds1 = dlp.TrajectDbRlvrIterableDataset(ring_path=[ring_a, ring_b], timeout_s=0.2)
            first_pass = []
            for b in ds1:
                first_pass.append(b["tokens"].read_flat()[0])
                b.release()
                if len(first_pass) == 13:  # all 10 of A + 3 of B
                    break
            self.assertEqual(first_pass, [1000 + i for i in range(10)] + [2000, 2001, 2002])

            state = ds1.state_dict()
            ds2 = dlp.TrajectDbRlvrIterableDataset(ring_path=[ring_a, ring_b], timeout_s=0.2)
            ds2.load_state_dict(state)
            resumed = []
            for b in ds2:
                resumed.append(b["tokens"].read_flat()[0])
                b.release()
            self.assertEqual(resumed, [2000 + i for i in range(3, 10)])

            # Also verify timeout on ring B followed by re-iteration does not discard ring B batches.
            ring_c = os.path.join(tmp, "ring_c.shm")
            ring_d = os.path.join(tmp, "ring_d.shm")
            wc = _TestShmRingWriter(ring_c, slot_count=16, slot_stride=1024)
            wd = _TestShmRingWriter(ring_d, slot_count=16, slot_stride=1024)
            for i in range(5):
                wc.push_int64_batch([3000 + i])
            wc.close_producer()

            ds3 = dlp.TrajectDbRlvrIterableDataset(ring_path=[ring_c, ring_d], timeout_s=0.05)
            seen_c = []
            with self.assertRaises(TimeoutError):
                for b in ds3:
                    seen_c.append(b["tokens"].read_flat()[0])
                    b.release()
            self.assertEqual(seen_c, [3000 + i for i in range(5)])

            for i in range(4):
                wd.push_int64_batch([4000 + i])
            wd.close_producer()
            seen_d = []
            for b in ds3:
                seen_d.append(b["tokens"].read_flat()[0])
                b.release()
            self.assertEqual(seen_d, [4000 + i for i in range(4)])

    def test_rlvr_dataset_and_batches_pickle_across_spawn_worker(self):
        stream = _make_tdbdl1_stream(6, payload_ints=8)
        ds = dlp.TrajectDbRlvrIterableDataset(stream_bytes=stream, framework=None)

        # Dataset itself pickles cleanly (no unpicklable _state_lock / _ssl_ctx).
        ds_rt = pickle.loads(pickle.dumps(ds))
        self.assertIsInstance(ds_rt, dlp.TrajectDbRlvrIterableDataset)

        # Individual TdbdlFrameBatch, TdbdlTensorView, ShmTensorBatch, and ShmTensorView pickle cleanly.
        b0, _ = dlp.decode_dlpack_stream_frame(stream)
        b0_rt = pickle.loads(pickle.dumps(b0))
        self.assertEqual(b0_rt["tokens"].read_flat(), b0["tokens"].read_flat())
        self.assertEqual(b0_rt["tokens"].data_ptr % dlp.TENSOR_ALIGNMENT, 0)
        v0_rt = pickle.loads(pickle.dumps(b0["tokens"]))
        self.assertEqual(v0_rt.read_flat(), b0["tokens"].read_flat())
        self.assertEqual(v0_rt.data_ptr % dlp.TENSOR_ALIGNMENT, 0)
        b0.release()
        b0_rt.release()
        v0_rt.release()

        with tempfile.TemporaryDirectory() as tmp:
            ring_path = os.path.join(tmp, "pickle_ring.shm")
            w = _TestShmRingWriter(ring_path, slot_count=4, slot_stride=1024)
            w.push_int64_batch([7, 8, 9, 10])
            w.close_producer()
            with dlp.ShmRingReader(ring_path) as r:
                sb = r.pop_batch(timeout_s=1.0)
                assert sb is not None
                sb_rt = pickle.loads(pickle.dumps(sb))
                sv_rt = pickle.loads(pickle.dumps(sb["tokens"]))
                self.assertEqual(sb_rt["tokens"].read_flat(), (7, 8, 9, 10))
                self.assertEqual(sv_rt.read_flat(), (7, 8, 9, 10))
                sb.release()
                sb_rt.release()
                sv_rt.release()

        # Real cross-process spawn worker sending framework=None batches over Queue.
        ctx = multiprocessing.get_context("spawn")
        q = ctx.Queue()
        proc = ctx.Process(target=_spawn_rlvr_worker, args=(ds, q))
        proc.start()
        received = []
        try:
            while True:
                item = q.get(timeout=15.0)
                if item is None:
                    break
                received.append((item.batch_seq, item["tokens"].read_flat(), item["tokens"].data_ptr % 64))
                item.release()
        finally:
            proc.join(timeout=10.0)
            if proc.is_alive():
                proc.terminate()
                proc.join(timeout=5.0)
        self.assertEqual(proc.exitcode, 0)
        self.assertEqual([r[0] for r in received], list(range(6)))
        self.assertTrue(all(r[2] == 0 for r in received))
        self.assertEqual(received[3][1], tuple(300 + j for j in range(8)))

    def test_http_rlvr_buffers_page_before_yield_and_reconnects_on_short_read(self):
        import base64

        def make_cursor(seq: int) -> str:
            payload = json.dumps(
                {
                    "v": 1,
                    "epoch": 0,
                    "rank": 0,
                    "world_size": 1,
                    "seq_cursor": seq,
                    "groups_consumed": seq,
                    "seed": 0,
                    "tenant_id": "t_http",
                    "min_policy_version": 0,
                    "partition_fingerprint": 0,
                }
            ).encode("utf-8")
            crc = dlp.crc32c_append(dlp.crc32c(b"TDBCUR01."), payload)
            return f"TDBCUR01.{base64.b64encode(payload).decode('ascii')}.{crc:08x}"

        frames = []
        for i in range(4):
            raw = struct.pack("<2048q", *[i * 10000 + j for j in range(2048)])
            frames.append(
                dlp.encode_dlpack_stream_frame(
                    [("tokens", dlp.DLDataType(dlp.KDL_INT, 64, 1), (2048,), raw)],
                    epoch=0,
                    rank=0,
                    world_size=1,
                    batch_seq=i,
                    flags=dlp.TDBDL1_FLAG_CRC32C | (dlp.TDBDL1_FLAG_FINAL_FRAME if i == 3 else 0),
                    cursor_token=make_cursor(i + 1),
                )
            )
        full_body = b"".join(frames)
        handler_done = threading.Event()
        req_cursors: list[str | None] = []
        truncate_first = [True]

        class BufferedAndReconnectHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                import urllib.parse

                qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
                cur = qs.get("cursor", [None])[0]
                req_cursors.append(cur)
                if truncate_first[0]:
                    truncate_first[0] = False
                    # Send 2 full frames + half of frame 2 with full Content-Length, then close.
                    partial = frames[0] + frames[1] + frames[2][: len(frames[2]) // 2]
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("X-TrajectDB-Has-More", "false")
                    self.send_header("Content-Length", str(len(full_body)))
                    self.end_headers()
                    self.wfile.write(partial)
                    self.wfile.flush()
                    self.close_connection = True
                    return
                tail = frames[2] + frames[3]
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("X-TrajectDB-Has-More", "false")
                self.send_header("Content-Length", str(len(tail)))
                self.end_headers()
                self.wfile.write(tail)
                self.wfile.flush()
                handler_done.set()

        srv, thr, url = _start_server(BufferedAndReconnectHandler)
        try:
            ds = dlp.TrajectDbRlvrIterableDataset(
                endpoint=f"{url}/api/v1/training/grpo/stream",
                tenant_id="t_http",
                max_retries=2,
                backoff_base_secs=0.01,
            )
            got_seqs = []
            for b in ds:
                got_seqs.append(b.batch_seq)
                if b.batch_seq == 2:
                    # Server finished writing the entire second response BEFORE batch 2 was yielded!
                    self.assertTrue(handler_done.wait(timeout=1.0))
                    time.sleep(0.15)
                b.release()
            self.assertEqual(got_seqs, [0, 1, 2, 3])
            self.assertEqual(len(req_cursors), 2)
            self.assertIsNone(req_cursors[0])
            self.assertEqual(req_cursors[1], make_cursor(2))
        finally:
            _stop_server(srv, thr)

    def test_setup_normalizes_versioned_lib_name_and_clears_stale_native_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "sdk"
            source.mkdir()
            fake_setup = source / "setup.py"
            fake_setup.write_text((SDK_DIR / "setup.py").read_text(encoding="utf-8"), encoding="utf-8")

            import platform as _plat

            canonical = {
                "Windows": "trajectdb.dll",
                "Darwin": "libtrajectdb.dylib",
            }.get(_plat.system(), "libtrajectdb.so")
            versioned_name = {
                "Windows": "trajectdb-1.12.0.dll",
                "Darwin": "libtrajectdb-1.12.0.dylib",
            }.get(_plat.system(), "libtrajectdb-1.12.0.so")

            old_fixture = root / canonical
            old_fixture.write_bytes(b"OLD_STALE_ENGINE_BINARY")
            new_fixture = root / versioned_name
            new_fixture.write_bytes(b"NEW_VERSIONED_ENGINE_BINARY")

            build_lib = root / "build_lib"
            fake_setuptools = types.ModuleType("setuptools")
            fake_setuptools.Distribution = type("Distribution", (), {"has_ext_modules": lambda self: False})
            fake_setuptools.setup = lambda **kwargs: None
            fake_cmd = types.ModuleType("setuptools.command")
            fake_bdist = types.ModuleType("setuptools.command.bdist_wheel")
            fake_bdist.bdist_wheel = type("bdist_wheel", (), {"get_tag": lambda self: ("py3", "none", "any")})
            fake_build_py = types.ModuleType("setuptools.command.build_py")
            fake_build_py.build_py = type(
                "build_py",
                (),
                {
                    "__init__": lambda self, *a, **k: None,
                    "run": lambda self: None,
                    "get_outputs": lambda self, **k: [],
                },
            )
            stub_mods = {
                "setuptools": fake_setuptools,
                "setuptools.command": fake_cmd,
                "setuptools.command.bdist_wheel": fake_bdist,
                "setuptools.command.build_py": fake_build_py,
            }

            def run_build_py(lib_path: Path, mod_name: str) -> None:
                spec = importlib.util.spec_from_file_location(mod_name, fake_setup)
                mod = importlib.util.module_from_spec(spec)
                with patch.dict(os.environ, {"TRAJECTDB_LIB_PATH": str(lib_path)}, clear=False), patch.dict(
                    sys.modules, stub_mods
                ):
                    spec.loader.exec_module(mod)
                cmd = mod.BuildPyWithNativeMeta()
                cmd.build_lib = str(build_lib)
                cmd.editable_mode = False
                cmd.run()

            # Stage canonical old library first, then rebuild in the same build_lib with versioned name.
            run_build_py(old_fixture, "test_setup_versioned_step0")
            native_dir = build_lib / "_trajectdb_native"
            self.assertEqual([p.name for p in native_dir.iterdir()], [canonical])
            self.assertEqual((native_dir / canonical).read_bytes(), b"OLD_STALE_ENGINE_BINARY")

            # Also plant a leftover versioned file (e.g. libtrajectdb.so.1) to ensure cleanup removes it.
            (native_dir / f"{canonical}.1").write_bytes(b"LEFTOVER_SONAME")

            run_build_py(new_fixture, "test_setup_versioned_step1")
            self.assertEqual([p.name for p in native_dir.iterdir()], [canonical])
            self.assertEqual((native_dir / canonical).read_bytes(), b"NEW_VERSIONED_ENGINE_BINARY")
            meta_text = (build_lib / "_trajectdb_build_meta.py").read_text(encoding="utf-8")
            self.assertIn(f"BUNDLED_LIB_NAME = {canonical!r}", meta_text)



def _test_picklable_ssl_context_factory() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = True
    return ctx


class PythonSdkHardeningRegressionTests(unittest.TestCase):
    """Regression tests for SDK transport, batching and recovery behavior."""

    def test_f01_rlvr_origin_bound_credentials_and_live_key_removal(self):
        stream_bytes = _make_tdbdl1_stream(1, rank=0, world_size=1)
        seen_a: List[Tuple[str, Optional[str]]] = []
        seen_b: List[Tuple[str, Optional[str]]] = []

        def make_handler(bucket):
            class H(http.server.BaseHTTPRequestHandler):
                def log_message(self, *args):
                    pass

                def do_GET(self):
                    bucket.append(("GET", self.headers.get("Authorization")))
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("X-TrajectDB-Has-More", "false")
                    self.send_header("Content-Length", str(len(stream_bytes)))
                    self.end_headers()
                    self.wfile.write(stream_bytes)

                def do_POST(self):
                    n = int(self.headers.get("Content-Length", "0"))
                    if n:
                        self.rfile.read(n)
                    bucket.append(("POST", self.headers.get("Authorization")))
                    body = b'{"updated_count":1,"tenant_id":"default"}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

            return H

        srv_a, thr_a, url_a = _start_server(make_handler(seen_a))
        srv_b, thr_b, url_b = _start_server(make_handler(seen_b))
        cli_a = trajectdb.TrajectClient(url_a, api_key="secret-origin-a", max_retries=0)
        cli_https = trajectdb.TrajectClient(
            url_a.replace("http://", "https://"), api_key="https-only-secret", max_retries=0
        )
        try:
            # Same origin inherits client bearer token on GET and POST.
            ds_same = dlp.TrajectDbRlvrIterableDataset(
                endpoint=f"{url_a}/api/v1/training/grpo/stream", client=cli_a
            )
            for b in ds_same:
                b.release()
            ds_same.update_priorities([1], [1.0])
            self.assertEqual(seen_a, [("GET", "Bearer secret-origin-a"), ("POST", "Bearer secret-origin-a")])

            # Different port must NOT inherit client bearer token on GET or priority POST.
            ds_diff_port = dlp.TrajectDbRlvrIterableDataset(
                endpoint=f"{url_b}/api/v1/training/grpo/stream", client=cli_a
            )
            for b in ds_diff_port:
                b.release()
            ds_diff_port.update_priorities([1], [1.0])
            self.assertEqual(seen_b, [("GET", None), ("POST", None)])

            # Priority endpoint on another port must NOT inherit client bearer token even if stream is same-origin.
            seen_b.clear()
            ds_split_prio = dlp.TrajectDbRlvrIterableDataset(
                endpoint=f"{url_a}/api/v1/training/grpo/stream",
                priority_endpoint=f"{url_b}/api/v1/training/per/priorities",
                client=cli_a,
            )
            ds_split_prio.update_priorities([1], [1.0])
            self.assertEqual(seen_b, [("POST", None)])

            # Explicit caller auth is preserved for another origin.
            seen_b.clear()
            ds_explicit = dlp.TrajectDbRlvrIterableDataset(
                endpoint=f"{url_b}/api/v1/training/grpo/stream",
                client=cli_a,
                headers={"Authorization": "Bearer explicit-b-token"},
            )
            for b in ds_explicit:
                b.release()
            self.assertEqual(seen_b, [("GET", "Bearer explicit-b-token")])

            # HTTPS client must NEVER inherit token onto HTTP endpoint (implicit TLS downgrade).
            seen_a.clear()
            ds_downgrade = dlp.TrajectDbRlvrIterableDataset(
                endpoint=f"{url_a}/api/v1/training/grpo/stream", client=cli_https
            )
            for b in ds_downgrade:
                b.release()
            self.assertEqual(seen_a, [("GET", None)])

            # Clearing api_key on a live client must stop sending auth immediately (no stale cached fallback).
            seen_a.clear()
            cli_a.api_key = None
            for b in ds_same:
                b.release()
            ds_same.update_priorities([1], [1.0])
            self.assertEqual(seen_a, [("GET", None), ("POST", None)])

            # Pickled worker preserves origin restriction too.
            seen_a.clear()
            seen_b.clear()
            cli_a.api_key = "worker-secret-a"
            ds_pickled_diff = pickle.loads(
                pickle.dumps(
                    dlp.TrajectDbRlvrIterableDataset(
                        endpoint=f"{url_b}/api/v1/training/grpo/stream", client=cli_a
                    )
                )
            )
            for b in ds_pickled_diff:
                b.release()
            self.assertEqual(seen_b, [("GET", None)])
        finally:
            cli_a.close()
            cli_https.close()
            _stop_server(srv_a, thr_a)
            _stop_server(srv_b, thr_b)

    def test_f02_short_first_frame_and_mid_page_truncation_do_not_skip_batches(self):
        import base64
        def make_cursor(seq: int) -> str:
            payload = json.dumps(
                {
                    "v": 1,
                    "epoch": 0,
                    "rank": 0,
                    "world_size": 1,
                    "seq_cursor": seq,
                    "groups_consumed": seq,
                    "seed": 42,
                    "tenant_id": "t_priority",
                    "min_policy_version": 0,
                    "partition_fingerprint": 0,
                }
            ).encode("utf-8")
            crc = dlp.crc32c_append(dlp.crc32c(b"TDBCUR01."), payload)
            return f"TDBCUR01.{base64.b64encode(payload).decode('ascii')}.{crc:08x}"

        frames = [
            dlp.encode_dlpack_stream_frame(
                [("tokens", dlp.DLDataType(0, 64, 1), (2,), struct.pack("<2q", i * 10, i * 10 + 1))],
                epoch=0,
                rank=0,
                world_size=1,
                batch_seq=i,
                flags=dlp.TDBDL1_FLAG_CRC32C | (dlp.TDBDL1_FLAG_FINAL_FRAME if i == 2 else 0),
                cursor_token=make_cursor(i + 1),
            )
            for i in range(3)
        ]
        full_page = b"".join(frames)
        req_cursors: List[Optional[str]] = []
        calls = [0]

        class TruncatingPageHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                calls[0] += 1
                qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
                cur = qs.get("cursor", [None])[0]
                req_cursors.append(cur)
                # Server always advertises page-end cursor (cursor 3) in X-TrajectDB-Cursor header.
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("X-TrajectDB-Has-More", "false")
                self.send_header("X-TrajectDB-Cursor", make_cursor(3))
                if calls[0] == 1:
                    # Truncate inside frame 0 (contains TDBDL1 magic + partial frame 0).
                    self.send_header("Content-Length", str(len(full_page)))
                    self.end_headers()
                    self.wfile.write(frames[0][:24])
                    self.wfile.flush()
                    self.close_connection = True
                    return
                if calls[0] == 2:
                    # Deliver full frame 0 + truncated frame 1.
                    self.send_header("Content-Length", str(len(full_page)))
                    self.end_headers()
                    self.wfile.write(frames[0] + frames[1][:20])
                    self.wfile.flush()
                    self.close_connection = True
                    return
                # Attempt 3: server resumes from cursor 1 -> delivers frames 1 and 2.
                rem = b"".join(frames[1:]) if cur == make_cursor(1) else full_page
                self.send_header("Content-Length", str(len(rem)))
                self.end_headers()
                self.wfile.write(rem)

        srv, thr, url = _start_server(TruncatingPageHandler)
        try:
            ds = dlp.TrajectDbRlvrIterableDataset(
                endpoint=f"{url}/api/v1/training/grpo/stream",
                tenant_id="t_priority",
                max_retries=3,
                backoff_base_secs=0.01,
            )
            seqs = []
            for b in ds:
                seqs.append(b.batch_seq)
                b.release()
            self.assertEqual(seqs, [0, 1, 2])
            self.assertEqual(req_cursors, [None, None, make_cursor(1)])
        finally:
            _stop_server(srv, thr)

        # Always-truncating first frame must fail boundedly instead of skipping.
        bad_calls = [0]

        class AlwaysShortFirstFrame(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                bad_calls[0] += 1
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("X-TrajectDB-Has-More", "false")
                self.send_header("X-TrajectDB-Cursor", make_cursor(3))
                self.send_header("Content-Length", str(len(full_page)))
                self.end_headers()
                self.wfile.write(frames[0][:20])
                self.close_connection = True

        srv2, thr2, url2 = _start_server(AlwaysShortFirstFrame)
        try:
            ds2 = dlp.TrajectDbRlvrIterableDataset(
                endpoint=f"{url2}/api/v1/training/grpo/stream",
                tenant_id="t_priority",
                max_retries=2,
                backoff_base_secs=0.01,
            )
            with self.assertRaises((http.client.IncompleteRead, ValueError)):
                list(ds2)
            self.assertEqual(bad_calls[0], 3)
        finally:
            _stop_server(srv2, thr2)

    def test_a7_a8_f03_f14_batch_400_stop_rule_and_no_partial_acceptance_replay(self):
        # 1. Partial acceptance on 400 (coordinator mixed shard result) must NOT split or replay.
        partial_reqs = [0]

        class Partial400Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length", "0"))
                if n:
                    self.rfile.read(n)
                partial_reqs[0] += 1
                body = b'{"ingested":2,"rejected":2,"shards_written":1,"error":"shard 1 HTTP 400: bad"}'
                self.send_response(400)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv1, thr1, url1 = _start_server(Partial400Handler)
        errs1 = []
        cli1 = trajectdb.TrajectClient(
            url1, batch_export=True, batch_flush_secs=60, max_retries=0,
            on_export_error=lambda rows, exc: errs1.append((len(rows), exc)),
        )
        try:
            for i in range(4):
                cli1.batch_processor.enqueue({"name": f"s{i}"})
            cli1.batch_processor.flush(timeout=5)
            self.assertEqual(partial_reqs[0], 1)
            self.assertEqual(cli1.batch_processor.exported_spans, 0)
            self.assertEqual(cli1.batch_processor.failed_spans, 4)
            self.assertEqual(len(errs1), 1)
            self.assertEqual(getattr(errs1[0][1], "ingested", None), 2)
            self.assertEqual(getattr(errs1[0][1], "shards_written", None), 1)
        finally:
            cli1.close()
            _stop_server(srv1, thr1)

        # 2. Request-level 400 (malformed Host header) stops at 1 request and 1 callback.
        host_reqs = [0]

        class Host400Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length", "0"))
                if n:
                    self.rfile.read(n)
                host_reqs[0] += 1
                body = b'{"error":"malformed Host header"}'
                self.send_response(400)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv2, thr2, url2 = _start_server(Host400Handler)
        errs2 = []
        cli2 = trajectdb.TrajectClient(
            url2, batch_export=True, batch_size=64, batch_flush_secs=60, max_retries=0,
            on_export_error=lambda rows, exc: errs2.append(len(rows)),
        )
        try:
            for i in range(64):
                cli2.batch_processor.enqueue({"name": f"h{i}"})
            cli2.batch_processor.flush(timeout=5)
            self.assertEqual(host_reqs[0], 1)
            self.assertEqual(errs2, [64])
            self.assertEqual(cli2.batch_processor.failed_spans, 64)
        finally:
            cli2.close()
            _stop_server(srv2, thr2)

        # 3. Opaque all-bad 400 stops after 8 consecutive singleton failures with 0 accepted spans.
        opaque_reqs = [0]

        class Opaque400Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length", "0"))
                if n:
                    self.rfile.read(n)
                opaque_reqs[0] += 1
                body = b'{"error":"invalid span payload"}'
                self.send_response(400)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv3, thr3, url3 = _start_server(Opaque400Handler)
        errs3 = []
        cli3 = trajectdb.TrajectClient(
            url3, batch_export=True, batch_size=64, batch_flush_secs=60, max_retries=0,
            on_export_error=lambda rows, exc: errs3.append(len(rows)),
        )
        try:
            for i in range(64):
                cli3.batch_processor.enqueue({"name": f"o{i}"})
            cli3.batch_processor.flush(timeout=5)
            self.assertLess(opaque_reqs[0], 30)
            self.assertEqual(sum(errs3), 64)
            self.assertEqual(cli3.batch_processor.failed_spans, 64)
        finally:
            cli3.close()
            _stop_server(srv3, thr3)

    def test_a9_f06_priority_tenant_resolution_conflict_and_response_verification(self):
        seen_posts: List[Tuple[Optional[str], Dict[str, Any]]] = []
        reply_tenant = ["acme"]

        class TenantHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(n))
                seen_posts.append((self.headers.get("X-TrajectDB-Tenant"), body))
                resp = json.dumps({"updated_count": len(body["sample_ids"]), "tenant_id": reply_tenant[0]}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)

        srv, thr, url = _start_server(TenantHandler)
        try:
            # URL-only ?tenant_id=acme, URL-only ?tenant=acme, header-only X-TrajectDB-Tenant: acme
            cases = [
                dlp.TrajectDbRlvrIterableDataset(endpoint=f"{url}/api/v1/training/grpo/stream?tenant_id=acme"),
                dlp.TrajectDbRlvrIterableDataset(endpoint=f"{url}/api/v1/training/grpo/stream?tenant=acme"),
                dlp.TrajectDbRlvrIterableDataset(
                    endpoint=f"{url}/api/v1/training/grpo/stream",
                    headers={"X-TrajectDB-Tenant": "acme"},
                ),
                dlp.TrajectDbRlvrIterableDataset(
                    endpoint=f"{url}/api/v1/training/grpo/stream", tenant_id="acme"
                ),
            ]
            for ds in cases:
                res = ds.update_priorities([11], [2.0])
                self.assertEqual(res["tenant_id"], "acme")
                self.assertEqual(seen_posts[-1][0], "acme")
                self.assertEqual(seen_posts[-1][1]["tenant_id"], "acme")

            # Server answering with wrong tenant ("default") must be rejected!
            reply_tenant[0] = "default"
            with self.assertRaisesRegex(ValueError, "tenant_id"):
                cases[0].update_priorities([11], [2.0])

            # Conflicting tenant sources must raise ValueError immediately.
            with self.assertRaisesRegex(ValueError, "conflicting tenant_id"):
                dlp.TrajectDbRlvrIterableDataset(
                    endpoint=f"{url}/api/v1/training/grpo/stream?tenant_id=acme",
                    tenant_id="beta",
                )
            with self.assertRaisesRegex(ValueError, "conflicting tenant_id"):
                dlp.TrajectDbRlvrIterableDataset(
                    endpoint=f"{url}/api/v1/training/grpo/stream?tenant_id=acme",
                    headers={"X-TrajectDB-Tenant": "beta"},
                )

            # Empty update_priorities([], []) succeeds locally without sending a 400-rejected empty POST.
            before = len(seen_posts)
            empty_res = cases[0].update_priorities([], [])
            self.assertEqual(empty_res["updated_count"], 0)
            self.assertEqual(len(seen_posts), before)
        finally:
            _stop_server(srv, thr)

    def test_f08_worker_serialization_tls_precedence_and_custom_ssl_context(self):
        unverified_cli = trajectdb.TrajectClient("https://127.0.0.1:9443", verify=False)
        try:
            # Explicit verify=True must NOT inherit client's verify=False after pickling.
            ds_strict = dlp.TrajectDbRlvrIterableDataset(
                endpoint="https://127.0.0.1:9443/api/v1/training/grpo/stream",
                client=unverified_cli,
                verify=True,
            )
            rt = pickle.loads(pickle.dumps(ds_strict))
            self.assertTrue(rt.verify)
            self.assertIsNotNone(rt._ssl_ctx)
            self.assertNotEqual(rt._ssl_ctx.verify_mode, ssl.CERT_NONE)

            # Custom non-reconstructable SSLContext without factory must fail loudly on pickle.
            custom_ctx = ssl.create_default_context()
            ds_custom = dlp.TrajectDbRlvrIterableDataset(
                endpoint="https://127.0.0.1:9443/api/v1/training/grpo/stream",
                ssl_context=custom_ctx,
            )
            with self.assertRaises(TypeError):
                pickle.dumps(ds_custom)

            ray_custom = dlp.TrajectDbRayDatasource(
                endpoint="https://127.0.0.1:9443/api/v1/training/grpo/stream",
                ssl_context=custom_ctx,
            )
            with self.assertRaises(TypeError):
                pickle.dumps(ray_custom)
            with self.assertRaises(TypeError):
                ray_custom.get_read_tasks(1)

            # Picklable ssl_context_factory round-trips cleanly.
            ds_factory = dlp.TrajectDbRlvrIterableDataset(
                endpoint="https://127.0.0.1:9443/api/v1/training/grpo/stream",
                ssl_context_factory=_test_picklable_ssl_context_factory,
            )
            rt_factory = pickle.loads(pickle.dumps(ds_factory))
            self.assertIsNotNone(rt_factory._ssl_ctx)
            self.assertTrue(rt_factory._ssl_ctx.check_hostname)
        finally:
            unverified_cli.close()

    def test_f09_shm_strict_precommit_cap_and_bounded_http_reads(self):
        with tempfile.TemporaryDirectory() as tmp:
            # 1. Pre-commit byte cap stops BEFORE crossing cap and rejects oversized first slot without retiring.
            ring = os.path.join(tmp, "strict_cap.shm")
            w = _TestShmRingWriter(ring, slot_count=8, slot_stride=2048)
            for i in range(4):
                w.push_int64_batch([i] * 16)  # ~320 bytes per TDBDL1 frame
            w.close_producer()

            # Tiny cap smaller than a single frame must reject without retiring slot 0.
            with self.assertRaises(ValueError):
                dlp.TrajectDbGrainSource(ring_path=ring, timeout_s=0.2, max_drain_bytes=64)
            self.assertEqual(w.read_seq(), 0)

            # Cap allowing only 1 frame drains strictly 1 frame and leaves slots 1..3 unread.
            grain = dlp.TrajectDbGrainSource(ring_path=ring, timeout_s=0.2, max_drain_bytes=500)
            self.assertEqual(len(grain), 1)
            self.assertEqual(w.read_seq(), 1)
            b0 = grain[0]
            self.assertEqual(b0.batch_seq, 0)
            b0.release()

        # 2. Bounded HTTP page reads reject oversized Content-Length and chunked/unbounded responses.
        big_payload = b"X" * 4096

        class OversizedHttpHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def do_GET(self):
                if "chunked" in self.path:
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Transfer-Encoding", "chunked")
                    self.end_headers()
                    chunk = b'{"batches":[' + b"1," * 1024 + b"1]}"
                    self.wfile.write(f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n0\r\n\r\n")
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(big_payload)))
                self.end_headers()
                self.wfile.write(big_payload)

        srv, thr, url = _start_server(OversizedHttpHandler)
        try:
            ds_cl = dlp.TrajectDbRlvrIterableDataset(
                endpoint=f"{url}/api/v1/training/grpo/stream",
                max_page_bytes=512,
                max_retries=0,
            )
            with self.assertRaisesRegex(ValueError, "exceeds limit|exceeded limit"):
                list(ds_cl)

            ds_chunked = dlp.TrajectDbRlvrIterableDataset(
                endpoint=f"{url}/chunked",
                max_json_page_bytes=512,
                max_retries=0,
            )
            with self.assertRaisesRegex(ValueError, "exceeds limit|exceeded limit"):
                list(ds_chunked)
        finally:
            _stop_server(srv, thr)

    def test_f10_priority_post_no_blind_retry_without_idempotency_contract(self):
        post_calls = [0]
        seen_keys: List[Optional[str]] = []
        mode = ["drop"]

        class PrioPostHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length", "0"))
                if n:
                    self.rfile.read(n)
                post_calls[0] += 1
                seen_keys.append(self.headers.get("Idempotency-Key"))
                if mode[0] == "drop":
                    self.close_connection = True
                    return
                if mode[0] == "503_retry_after" and post_calls[0] == 1:
                    body = b'{"error":"busy"}'
                    self.send_response(503)
                    self.send_header("Retry-After", "0.01")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                body = b'{"updated_count":1,"tenant_id":"default"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv, thr, url = _start_server(PrioPostHandler)
        try:
            # Lost reply after commit must NOT retry POST; raises PriorityUpdateOutcomeUncertainError.
            ds_std = dlp.TrajectDbRlvrIterableDataset(
                endpoint=f"{url}/api/v1/training/grpo/stream",
                max_retries=3,
                backoff_base_secs=0.01,
            )
            with self.assertRaises(dlp.PriorityUpdateOutcomeUncertainError):
                ds_std.update_priorities([1], [0.9])
            self.assertEqual(post_calls[0], 1)

            # Custom priority_endpoint without idempotency key must NOT retry 503.
            post_calls[0] = 0
            mode[0] = "503_retry_after"
            ds_custom = dlp.TrajectDbRlvrIterableDataset(
                endpoint=f"{url}/api/v1/training/grpo/stream",
                priority_endpoint=f"{url}/custom/priorities",
                max_retries=3,
                backoff_base_secs=0.01,
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                ds_custom.update_priorities([1], [0.9])
            self.assertEqual(ctx.exception.code, 503)
            self.assertTrue(getattr(ctx.exception, "outcome_uncertain", False))
            self.assertEqual(post_calls[0], 1)

            # Explicit idempotency_key allows retrying with that exact stable key.
            post_calls[0] = 0
            seen_keys.clear()
            res = ds_custom.update_priorities([1], [0.9], idempotency_key="stable-prio-key-1")
            self.assertEqual(res["updated_count"], 1)
            self.assertEqual(post_calls[0], 2)
            self.assertEqual(seen_keys, ["stable-prio-key-1", "stable-prio-key-1"])
        finally:
            _stop_server(srv, thr)

    def test_priority_post_without_key_is_sent_once_for_every_retryable_status(self):
        seen_keys: List[Optional[str]] = []
        status = [503]

        class BusyPriorityHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                self.rfile.read(int(self.headers.get("Content-Length", "0")))
                seen_keys.append(self.headers.get("Idempotency-Key"))
                first = len(seen_keys) == 1
                body = b'{"error":"busy"}' if first else b'{"updated_count":1,"tenant_id":"default"}'
                self.send_response(status[0] if first else 200)
                if first:
                    self.send_header("Retry-After", "0.01")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv, thr, url = _start_server(BusyPriorityHandler)
        try:
            for priority_endpoint in (None, f"{url}/custom/priorities"):
                ds = dlp.TrajectDbRlvrIterableDataset(
                    endpoint=f"{url}/api/v1/training/grpo/stream",
                    priority_endpoint=priority_endpoint,
                    max_retries=3,
                    backoff_base_secs=0.01,
                )
                for code in (429, 502, 503, 504):
                    with self.subTest(priority_endpoint=priority_endpoint, code=code):
                        status[0] = code
                        seen_keys.clear()
                        with self.assertRaises(urllib.error.HTTPError) as ctx:
                            ds.update_priorities([1], [0.9])
                        self.assertEqual(ctx.exception.code, code)
                        self.assertEqual(getattr(ctx.exception, "outcome_uncertain", False), code != 429)
                        self.assertEqual(seen_keys, [None])

                        # The same reply is retried once the caller supplies a key.
                        seen_keys.clear()
                        res = ds.update_priorities([1], [0.9], idempotency_key="step-7")
                        self.assertEqual(res["updated_count"], 1)
                        self.assertEqual(seen_keys, ["step-7", "step-7"])

            # The server ignores a blank or over-long key, so such a key must not enable retries.
            seen_keys.clear()
            for bad_key in ("", " ", "a b", "k" * 257):
                with self.assertRaisesRegex(ValueError, "idempotency_key"):
                    ds.update_priorities([1], [0.9], idempotency_key=bad_key)
            self.assertEqual(seen_keys, [])
            ds_auto = dlp.TrajectDbRlvrIterableDataset(
                endpoint=f"{url}/api/v1/training/grpo/stream",
                headers={"idempotency-key": " "},
                allow_priority_retry=True,
                backoff_base_secs=0.01,
            )
            ds_auto.update_priorities([1], [0.9])
            self.assertEqual(len(seen_keys), 2)
            self.assertRegex(seen_keys[0], r"^[0-9a-f]{32}$")
            self.assertEqual(seen_keys[0], seen_keys[1])
        finally:
            _stop_server(srv, thr)

    def test_priority_response_must_confirm_tenant_on_every_endpoint(self):
        reply: List[Any] = [None]

        class PriorityReplyHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                self.rfile.read(int(self.headers.get("Content-Length", "0")))
                body = json.dumps(reply[0]).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        wrong_tenants = ("other", "", None, 7, ["acme"])
        srv, thr, url = _start_server(PriorityReplyHandler)
        try:
            # The route derived from a custom stream URL must confirm a configured tenant, whichever
            # way it was configured.
            stream = f"{url}/v1/rlvr/stream"
            restored = dlp.TrajectDbRlvrIterableDataset(endpoint=stream, max_retries=0)
            restored.load_state_dict({"version": 1, "tenant_id": "acme"})
            configured = {
                "argument": dlp.TrajectDbRlvrIterableDataset(
                    endpoint=stream, tenant_id="acme", max_retries=0
                ),
                "restored state": restored,
            }
            for query in ("tenant_id", "tenant"):
                configured[f"URL {query}"] = dlp.TrajectDbRlvrIterableDataset(
                    endpoint=f"{stream}?{query}=acme", max_retries=0
                )
            for header in ("X-TrajectDB-Tenant", "x-tenant-id"):
                configured[f"header {header}"] = dlp.TrajectDbRlvrIterableDataset(
                    endpoint=stream, headers={header: "acme"}, max_retries=0
                )
            for source, ds in configured.items():
                with self.subTest(derived_route_tenant_from=source):
                    reply[0] = {"ok": True, "tenant_id": "acme"}
                    self.assertEqual(ds.update_priorities([1], [0.9]), reply[0])
                    for unnamed in ({"ok": True, "updated": 1}, {}, [1], True, None):
                        reply[0] = unnamed
                        with self.assertRaisesRegex(ValueError, "no tenant_id; expected 'acme'"):
                            ds.update_priorities([1], [0.9])
                    for wrong in wrong_tenants + ("default",):
                        reply[0] = {"ok": True, "tenant_id": wrong}
                        with self.assertRaisesRegex(ValueError, "does not match expected tenant_id"):
                            ds.update_priorities([1], [0.9])

            # With no tenant configured there is nothing to confirm: a reply that omits the tenant is
            # logged, but one that names another tenant is still refused.
            untenanted = dlp.TrajectDbRlvrIterableDataset(endpoint=stream, max_retries=0)
            for ok_reply in ({"ok": True, "updated": 1}, [1], True):
                reply[0] = ok_reply
                with self.assertLogs("trajectdb_dlpack", level="WARNING") as logs:
                    self.assertEqual(untenanted.update_priorities([1], [0.9]), ok_reply)
                self.assertIn("without a tenant_id", logs.output[0])
            reply[0] = {"ok": True, "tenant_id": "default"}
            self.assertEqual(untenanted.update_priorities([1], [0.9]), reply[0])
            for wrong in wrong_tenants:
                reply[0] = {"ok": True, "tenant_id": wrong}
                with self.assertRaisesRegex(ValueError, "does not match expected tenant_id"):
                    untenanted.update_priorities([1], [0.9])

            for priority_endpoint in (None, f"{url}/custom/priorities"):
                for tenant in (None, "acme"):
                    expected = tenant or "default"
                    ds = dlp.TrajectDbRlvrIterableDataset(
                        endpoint=f"{url}/api/v1/training/grpo/stream",
                        priority_endpoint=priority_endpoint,
                        tenant_id=tenant,
                        max_retries=0,
                    )
                    with self.subTest(priority_endpoint=priority_endpoint, tenant=tenant):
                        reply[0] = {"updated_count": 1, "tenant_id": expected}
                        self.assertEqual(ds.update_priorities([1], [0.9]), reply[0])

                        reply[0] = {"updated_count": 1}
                        with self.assertRaisesRegex(ValueError, "no tenant_id"):
                            ds.update_priorities([1], [0.9])
                        for wrong in wrong_tenants:
                            reply[0] = {"updated_count": 1, "tenant_id": wrong}
                            with self.assertRaisesRegex(ValueError, "does not match expected tenant_id"):
                                ds.update_priorities([1], [0.9])
        finally:
            _stop_server(srv, thr)

    def test_ray_single_ring_fan_out_stays_within_max_drain_bytes(self):
        def peak_bytes(fn):
            gc.collect()
            tracemalloc.start()
            try:
                result = fn()
                return result, tracemalloc.get_traced_memory()[1]
            finally:
                tracemalloc.stop()

        def make_ring(path: str, frames: int, values: int) -> int:
            writer = _TestShmRingWriter(path, slot_count=8, slot_stride=8 * values + 4096)
            for i in range(frames):
                writer.push_int64_batch([i] * values)
            writer.close_producer()
            with dlp.ShmRingReader(path) as reader:
                return reader.peek_next_encoded_size(timeout_s=0.2)

        with tempfile.TemporaryDirectory() as tmp:
            ring = os.path.join(tmp, "fan_out.shm")
            frame_bytes = make_ring(ring, 8, 2048)
            self.assertGreater(frame_bytes, 16 * 1024)
            # Room for the drained frames and bookkeeping, but not for one more joined partition.
            cap = 8 * frame_bytes + frame_bytes
            ds = dlp.TrajectDbRayDatasource(ring_paths=ring, timeout_s=0.2, max_drain_bytes=cap)
            tasks, peak = peak_bytes(lambda: ds.get_read_tasks(2))
            self.assertLessEqual(peak, cap)
            self.assertEqual([t.metadata["num_blocks"] for t in tasks], [4, 4])
            self.assertEqual([t.metadata["size_bytes"] for t in tasks], [4 * frame_bytes] * 2)

            # A second split reuses the drained frames instead of copying them.
            again, peak = peak_bytes(lambda: ds.get_read_tasks(3))
            self.assertLess(peak, frame_bytes)
            for split in (tasks, again, pickle.loads(pickle.dumps(tasks))):
                rows = [(b.batch_seq, b["tokens"].read_flat()) for t in split for b in t()]
                self.assertEqual(rows, [(i, (i,) * 2048) for i in range(8)])

            # One frame that nearly fills the cap must not be held twice while it is encoded.
            single = os.path.join(tmp, "single.shm")
            frame_bytes = make_ring(single, 1, 8192)
            cap = frame_bytes + frame_bytes // 2
            grain, peak = peak_bytes(
                lambda: dlp.TrajectDbGrainSource(ring_path=single, timeout_s=0.2, max_drain_bytes=cap)
            )
            self.assertEqual(len(grain), 1)
            self.assertLessEqual(peak, cap)

    def test_f12_ambiguous_write_gated_on_mutations_409_and_flattened_shards(self):
        step = [0]

        class AmbHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                body = b'{"error":"SQLSTATE 40003 quoted in read","ambiguous":true}'
                self.send_response(500)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                n = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(n)
                step[0] += 1
                if self.path == "/api/v1/query" and b"SELECT" in raw:
                    body = b'{"error":"SQLSTATE 40003 in SELECT"}'
                    self.send_response(500)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path == "/api/v1/spans" and step[0] == 1:
                    # 409 + Retry-After carrying explicit outcome_unknown flag.
                    body = b'{"outcome_unknown":true,"error":"in-flight"}'
                    self.send_response(409)
                    self.send_header("Retry-After", "0.01")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path == "/api/v1/spans" and step[0] == 2:
                    # Second attempt returns a definite-looking 500 -> must STILL raise AmbiguousWriteError.
                    body = b'{"error":"storage error"}'
                    self.send_response(500)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                # Flattened coordinator shard string with embedded JSON ambiguous flag.
                body = json.dumps(
                    {"error": 'shard 0 HTTP 500: {"ambiguous":true,"detail":"raft timeout"}'}
                ).encode()
                self.send_response(500)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv, thr, url = _start_server(AmbHandler)
        cli = trajectdb.TrajectClient(url, max_retries=2, backoff_base_secs=0.01)
        try:
            # Reads quoting SQLSTATE 40003 / ambiguous=true must raise TrajectHttpError, NOT AmbiguousWriteError.
            with self.assertRaises(trajectdb.TrajectHttpError) as r1:
                cli.health()
            self.assertNotIsInstance(r1.exception, trajectdb.AmbiguousWriteError)

            with self.assertRaises(trajectdb.TrajectHttpError) as r2:
                cli.query("SELECT 1")
            self.assertNotIsInstance(r2.exception, trajectdb.AmbiguousWriteError)

            # Flagged 409 + Retry-After followed by plain 500 preserves AmbiguousWriteError.
            step[0] = 0
            with self.assertRaises(trajectdb.AmbiguousWriteError):
                cli.ingest_span({"name": "flagged409"})

            # Coordinator-flattened shard error string with "ambiguous":true raises AmbiguousWriteError on mutation.
            step[0] = 10
            with self.assertRaises(trajectdb.AmbiguousWriteError):
                cli.ingest_span({"name": "flattened"})
        finally:
            cli.close()
            _stop_server(srv, thr)

    def test_f13_sanitized_replay_redirect_and_receipt_errors(self):
        plan = {
            "remaining_cassettes": [
                {"tool_name": "secret_tool", "status": "ERROR", "result": "SENSITIVE_RESULT_TOKEN_98765"}
            ]
        }
        player = trajectdb.ReplayCassettePlayer(plan)
        with self.assertRaises(trajectdb.ReplayToolError) as ctx:
            player.play_tool("secret_tool")
        self.assertNotIn("SENSITIVE_RESULT_TOKEN_98765", str(ctx.exception))
        self.assertNotIn("SENSITIVE_RESULT_TOKEN_98765", repr(ctx.exception))
        self.assertEqual(ctx.exception.result, "SENSITIVE_RESULT_TOKEN_98765")

        class RedirSecretHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                self.send_response(302)
                self.send_header("Location", "https://alice:topsecret@other.test/next?token=secret_tok#frag")
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_POST(self):
                n = int(self.headers.get("Content-Length", "0"))
                if n:
                    self.rfile.read(n)
                body = b'{"ambiguous":true,"detail":"err"}'
                self.send_response(500)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv, thr, url = _start_server(RedirSecretHandler)
        cli = trajectdb.TrajectClient(url, max_retries=0)
        try:
            with self.assertRaises(trajectdb.TrajectHttpError) as ctx2:
                cli.health()
            self.assertIn("https://other.test/next", str(ctx2.exception))
            self.assertNotIn("topsecret", str(ctx2.exception))
            self.assertNotIn("secret_tok", str(ctx2.exception))

            full_key = "receipt-secret-abcdef1234567890"
            with self.assertRaises(trajectdb.AmbiguousWriteError) as ctx3:
                cli.ingest_span({"name": "x"}, idempotency_key=full_key)
            self.assertEqual(ctx3.exception.idempotency_key, full_key)
            self.assertNotIn(full_key, str(ctx3.exception))
        finally:
            cli.close()
            _stop_server(srv, thr)

    def test_f15_sql_escape_strings_and_transport_retry(self):
        self.assertTrue(trajectdb._is_read_only_sql("SELECT E'it\\'s; DROP TABLE spans'"))
        self.assertTrue(trajectdb._is_read_only_sql("SELECT e'can\\'t; INSERT INTO x VALUES (1)'"))
        self.assertTrue(trajectdb._is_read_only_sql("SELECT 'it''s; DROP TABLE spans'"))
        # In E'...', \\\\ is an escaped backslash so the following ' closes the literal -> mutating!
        self.assertFalse(trajectdb._is_read_only_sql("SELECT E'ends\\\\'; DROP TABLE spans"))
        # In standard '...', \\ is literal so the following ' closes the literal -> mutating!
        self.assertFalse(trajectdb._is_read_only_sql("SELECT 'ends\\'; DROP TABLE spans"))
        # Unterminated escape string is conservative -> mutating.
        self.assertFalse(trajectdb._is_read_only_sql("SELECT E'unterminated\\'"))

        # Transport retry check on dropped reply for E'...' read query.
        calls = [0]

        class EscQueryHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length", "0"))
                if n:
                    self.rfile.read(n)
                calls[0] += 1
                if calls[0] == 1:
                    self.close_connection = True
                    return
                body = b'{"columns":["v"],"rows":[["ok"]]}'
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv, thr, url = _start_server(EscQueryHandler)
        cli = trajectdb.TrajectClient(url, max_retries=1, backoff_base_secs=0.01)
        try:
            res = cli.query("SELECT E'it\\'s; DROP TABLE spans' AS v")
            self.assertEqual(res["rows"], [["ok"]])
            self.assertEqual(calls[0], 2)
        finally:
            cli.close()
            _stop_server(srv, thr)

    def test_sec_c_sibling_spans_with_trace_id_without_counter_increment(self):
        records: List[Dict[str, Any]] = []
        cli = trajectdb.TrajectClient("http://127.0.0.1:9", batch_export=False)
        cli.ingest_span = records.append
        t_tok = trajectdb._current_trace_id.set("external-trace-id-1234567890123456")
        s_tok = trajectdb._current_step.set(0)
        try:
            with cli.span("sib1"):
                pass
            with cli.span("sib2"):
                pass
            self.assertEqual([r["step_index"] for r in records], [0, 1])
        finally:
            trajectdb._current_step.reset(s_tok)
            trajectdb._current_trace_id.reset(t_tok)
            cli.close()

class UploadMediaCaptureTimeTests(unittest.TestCase):
    """Capture time and step index of `upload_media`."""

    TRACE = "00112233445566778899aabbccddeeff"

    def _recording_client(self):
        cli = trajectdb.TrajectClient("http://127.0.0.1:1")
        self.addCleanup(cli.close)
        calls = []
        cli._req = lambda method, path, body=None, **kw: calls.append((method, path, body)) or {}
        return cli, calls

    def test_upload_media_sends_capture_time_and_step(self):
        cli, calls = self._recording_client()
        cli.upload_media(self.TRACE, b"png", timestamp_ns=1700000000000000123, step_index=0)
        cli.upload_media(self.TRACE, b"png")
        self.assertEqual([c[:2] for c in calls], [("POST", "/api/v1/media")] * 2)
        self.assertEqual(calls[0][2]["timestamp_ns"], 1700000000000000123)
        self.assertEqual(calls[0][2]["step_index"], 0)
        self.assertNotIn("timestamp_ns", calls[1][2])
        self.assertNotIn("step_index", calls[1][2])

    def test_upload_media_refuses_invalid_capture_time(self):
        cli, calls = self._recording_client()
        for bad in (
            {"timestamp_ns": -1},
            {"timestamp_ns": True},
            {"timestamp_ns": 1.5},
            {"timestamp_ns": 2**64},
            {"step_index": -1},
            {"step_index": False},
            {"step_index": 2**32},
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                cli.upload_media(self.TRACE, b"png", **bad)
        self.assertEqual(calls, [])


class AmbiguousWriteOutcomeTests(unittest.TestCase):
    """Which failed writes are reported as unknown, and what the batch exporter does with them."""

    BAD_REQUEST = '{"error":"bad row"}'

    def _serve(self, answer):
        """Serve `answer(call_number, rows)`: `(status, body)`, or None to drop the reply."""
        calls = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _answer(self):
                raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                parsed = json.loads(raw) if raw else {}
                rows = parsed.get("spans", []) if isinstance(parsed, dict) else []
                calls.append((self.command, self.headers.get("Idempotency-Key"), len(rows)))
                reply = answer(len(calls), rows)
                if reply is None:
                    self.close_connection = True
                    return
                status, body = reply
                data = body.encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_POST = do_DELETE = _answer

        srv, thr, url = _start_server(Handler)
        self.addCleanup(_stop_server, srv, thr)
        return url, calls

    def _export(self, answer, names, *, max_retries=1):
        """Export one batch; return the processor, the calls and the export error callbacks."""
        url, calls = self._serve(answer)
        reported = []
        cli = trajectdb.TrajectClient(
            url,
            max_retries=max_retries,
            backoff_base_secs=0.01,
            backoff_max_secs=0.02,
            batch_export=True,
            batch_flush_secs=60,
            on_export_error=lambda rows, exc: reported.append(([r["name"] for r in rows], exc)),
        )
        self.addCleanup(cli.close)
        for name in names:
            cli.batch_processor.enqueue({"trace_id": "ab" * 16, "name": name})
        cli.batch_processor.flush(timeout=5)
        return cli.batch_processor, calls, reported

    def test_committed_body_and_lost_reply_then_500_are_ambiguous(self):
        # (1) The server says that the write is committed.
        url, calls = self._serve(
            lambda n, rows: (
                500,
                '{"error":"write committed at raft_index=7","committed":true,"retryable":false}',
            )
        )
        with trajectdb.TrajectClient(url, max_retries=1, backoff_base_secs=0.01) as cli:
            with self.assertRaises(trajectdb.AmbiguousWriteError) as ctx:
                cli.query("UPDATE t SET x = 1")
        self.assertEqual((ctx.exception.status, len(calls)), (500, 1))

        # (2) The first reply is lost, so the 500 of the retry does not settle the outcome.
        url, calls = self._serve(lambda n, rows: None if n == 1 else (500, '{"error":"storage error"}'))
        with trajectdb.TrajectClient(url, max_retries=1, backoff_base_secs=0.01) as cli:
            with self.assertRaises(trajectdb.AmbiguousWriteError) as ctx:
                cli.ingest_span({"name": "lost"})
        self.assertEqual((ctx.exception.status, len(calls)), (500, 2))
        self.assertEqual({c[1] for c in calls}, {ctx.exception.idempotency_key})

        # (3) A 4xx text that only quotes the marker stays a definite error.
        url, _ = self._serve(lambda n, rows: (400, json.dumps({"error": 'bad value {"committed": true}'})))
        with trajectdb.TrajectClient(url, max_retries=1, backoff_base_secs=0.01) as cli:
            with self.assertRaises(trajectdb.TrajectHttpError) as ctx:
                cli.query("UPDATE t SET x = 1")
        self.assertEqual(ctx.exception.status, 400)

        # A 500 on the only attempt is definite as well.
        url, _ = self._serve(lambda n, rows: (500, '{"error":"storage error"}'))
        with trajectdb.TrajectClient(url, max_retries=0) as cli:
            with self.assertRaises(trajectdb.TrajectHttpError):
                cli.ingest_span({"name": "refused"})

    def test_unkeyed_delete_that_the_server_reports_as_ambiguous(self):
        url, calls = self._serve(lambda n, rows: (500, '{"error":"wal fsync failed","ambiguous":true}'))
        with trajectdb.TrajectClient(url, max_retries=1, backoff_base_secs=0.01) as cli:
            with self.assertRaises(trajectdb.AmbiguousWriteError) as ctx:
                cli.drop_stream_source("src")
        self.assertEqual((ctx.exception.status, ctx.exception.idempotency_key), (500, ""))
        self.assertEqual(calls, [("DELETE", None, 0)])

    def test_batch_is_still_isolated_after_a_lost_reply(self):
        for status in (400, 422):
            with self.subTest(status=status):

                def answer(n, rows):
                    if n == 1:
                        return None
                    if any(r["name"] == "bad" for r in rows):
                        return status, self.BAD_REQUEST
                    return 200, "{}"

                names = [f"ok{i}" for i in range(9)] + ["bad"]
                bp, _, reported = self._export(answer, names)
                self.assertEqual((bp.exported_spans, bp.failed_spans), (9, 1))
                self.assertEqual([r[0] for r in reported], [["bad"]])

        def too_large(n, rows):
            if n == 1:
                return None
            return (413, '{"error":"too large"}') if len(rows) > 2 else (200, "{}")

        bp, _, reported = self._export(too_large, ["a", "b", "c", "d"])
        self.assertEqual((bp.exported_spans, bp.failed_spans, reported), (4, 0, []))

    def test_plain_409_after_a_lost_reply_fails_at_once(self):
        bp, calls, reported = self._export(
            lambda n, rows: None if n == 1 else (409, '{"error":"conflict"}'), ["a", "b"]
        )
        self.assertEqual((bp.exported_spans, bp.failed_spans, len(calls)), (0, 2, 2))
        self.assertEqual([r[0] for r in reported], [["a", "b"]])
        self.assertIsInstance(reported[0][1], trajectdb.AmbiguousWriteError)
        self.assertEqual(reported[0][1].status, 409)
        self.assertFalse(bp._is_retryable_outage_error(reported[0][1]))
        # Without the mark a 409 still means that the first attempt is in flight.
        in_flight = trajectdb.AmbiguousWriteError("in flight", idempotency_key="k", status=409)
        self.assertTrue(bp._is_retryable_outage_error(in_flight))

    def test_batch_is_not_split_when_the_server_reports_ambiguity(self):
        for status in (400, 413, 422):
            with self.subTest(status=status):
                bp, calls, reported = self._export(
                    lambda n, rows: (status, '{"error":"unknown","ambiguous":true}'), ["a", "b", "c", "d"]
                )
                self.assertEqual((bp.exported_spans, bp.failed_spans, len(calls)), (0, 4, 1))
                self.assertEqual([r[0] for r in reported], [["a", "b", "c", "d"]])

        # An earlier attempt that reported the ambiguity counts as well.
        bp, calls, _ = self._export(
            lambda n, rows: (503, '{"error":"busy","ambiguous":true}') if n == 1 else (413, "{}"),
            ["a", "b", "c", "d"],
        )
        self.assertEqual((bp.exported_spans, bp.failed_spans, len(calls)), (0, 4, 2))

    def test_partial_acceptance_after_a_lost_reply_is_not_sent_again(self):
        bp, calls, reported = self._export(
            lambda n, rows: None if n == 1 else (400, '{"error":"bad row","ingested":3}'),
            ["a", "b", "c", "d"],
        )
        self.assertEqual((bp.exported_spans, bp.failed_spans, len(calls)), (0, 4, 2))
        self.assertIsInstance(reported[0][1], trajectdb.AmbiguousWriteError)
        self.assertEqual(reported[0][1].ingested, 3)


class ExplicitRankChoiceTests(unittest.TestCase):
    """Sources that several ranks may share need an explicit choice."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name

    def _stream_file(self, stream):
        path = os.path.join(self.tmp, "shared.tdbdl1")
        with open(path, "wb") as fh:
            fh.write(stream)
        return path

    @staticmethod
    def _seqs(batches):
        seqs = []
        for batch in batches:
            seqs.append(batch.batch_seq)
            batch.release()
        return seqs

    def test_rlvr_shared_stream_needs_explicit_rank_choice(self):
        stream = _make_tdbdl1_stream(12, rank=0, world_size=1)
        for source in ({"stream_bytes": stream}, {"endpoint": self._stream_file(stream)}):
            with self.subTest(source=next(iter(source))):

                def read(rank, **choice):
                    return self._seqs(
                        dlp.TrajectDbRlvrIterableDataset(rank=rank, world_size=4, **source, **choice)
                    )

                for rank in range(4):
                    with self.assertRaisesRegex(ValueError, "shard_by_rank"):
                        read(rank)
                shards = [read(rank, shard_by_rank=True) for rank in range(4)]
                self.assertEqual([len(s) for s in shards], [3] * 4)
                self.assertEqual(sorted(sum(shards, [])), list(range(12)))
                self.assertEqual(read(1, shard_by_rank=False), list(range(12)))
                # One rank has nothing to choose.
                self.assertEqual(
                    self._seqs(dlp.TrajectDbRlvrIterableDataset(**source)), list(range(12))
                )

    def test_rlvr_ring_list_needs_explicit_scope_for_many_ranks(self):
        writers = []
        for i in range(4):
            writer = _TestShmRingWriter(os.path.join(self.tmp, f"ring{i}.shm"))
            for seq in range(3):
                writer.push_int64_batch([i, seq])
            writer.close_producer()
            writers.append(writer)
        paths = [w.path for w in writers]
        with self.assertRaisesRegex(ValueError, "ring_scope"):
            dlp.TrajectDbRlvrIterableDataset(ring_path=paths, rank=0, world_size=4)
        self.assertEqual([w.read_seq() for w in writers], [0] * 4)
        for rank in range(4):
            ds = dlp.TrajectDbRlvrIterableDataset(
                ring_path=paths, rank=rank, world_size=4, ring_scope="global", timeout_s=0.5
            )
            self.assertEqual(self._seqs(ds), [0, 1, 2])
            self.assertEqual([w.read_seq() for w in writers], [3 if i <= rank else 0 for i in range(4)])

    def test_ray_local_endpoint_splits_frames(self):
        path = self._stream_file(_make_tdbdl1_stream(12, rank=0, world_size=1))
        tasks = dlp.TrajectDbRayDatasource(endpoint=path).get_read_tasks(4)
        parts = [self._seqs(task()) for task in tasks]
        self.assertEqual([len(p) for p in parts], [3] * 4)
        self.assertEqual(sorted(sum(parts, [])), list(range(12)))


class RingPlanTests(unittest.TestCase):
    """Repeated plans over shared-memory rings."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name

    def _ring(self, name, batches, *, closed=True):
        writer = _TestShmRingWriter(os.path.join(self.tmp, name))
        for i in range(batches):
            writer.push_int64_batch([i, i + 10])
        if closed:
            writer.close_producer()
        return writer

    @staticmethod
    def _run(tasks):
        seqs = []
        for task in tasks:
            for batch in task():
                seqs.append(batch.batch_seq)
                batch.release()
        return seqs

    def test_ray_ring_replan_with_parallelism_one_uses_snapshot(self):
        for as_list in (False, True):
            with self.subTest(as_list=as_list):
                ring = self._ring(f"replan_{as_list}.shm", 6).path
                ds = dlp.TrajectDbRayDatasource(ring_paths=[ring] if as_list else ring, timeout_s=0.2)
                self.assertEqual(len(ds.get_read_tasks(3)), 3)
                self.assertEqual(self._run(ds.get_read_tasks(1)), list(range(6)))
                self.assertEqual(self._run(ds.get_read_tasks(3)), list(range(6)))

    def test_ray_ring_list_with_a_read_ring_is_refused(self):
        first, second = self._ring("r0.shm", 3), self._ring("r1.shm", 3)
        self.assertEqual(
            self._run(dlp.TrajectDbRayDatasource(ring_paths=first.path, timeout_s=0.2).get_read_tasks(1)),
            [0, 1, 2],
        )
        both = dlp.TrajectDbRayDatasource(ring_paths=[first.path, second.path], timeout_s=0.2)
        with self.assertRaisesRegex(ValueError, "r0.shm was already read"):
            self._run(both.get_read_tasks(1))
        self.assertEqual(second.read_seq(), 0)

    def test_ray_ring_plan_after_lazy_read_is_refused(self):
        ring = self._ring("lazy.shm", 6).path
        ds = dlp.TrajectDbRayDatasource(ring_paths=ring, timeout_s=0.2)
        self.assertEqual(self._run(ds.get_read_tasks(1)), list(range(6)))
        with self.assertRaisesRegex(ValueError, "lazy.shm was already read"):
            self._run(ds.get_read_tasks(1))
        # The refusal is not cached as an empty snapshot.
        for _ in range(2):
            with self.assertRaisesRegex(ValueError, "lazy.shm was already read"):
                ds.get_read_tasks(3)
        with self.assertRaisesRegex(ValueError, "lazy.shm was already read"):
            dlp.TrajectDbGrainSource(ring_path=ring, timeout_s=0.2)

    def test_ray_closed_ring_without_batches_stays_empty(self):
        ring = self._ring("never_used.shm", 0).path
        ds = dlp.TrajectDbRayDatasource(ring_paths=ring, timeout_s=0.2)
        self.assertEqual(self._run(ds.get_read_tasks(1)), [])
        self.assertEqual(self._run(ds.get_read_tasks(3)), [])

    def test_grain_partial_drain_logs_warning(self):
        ring = self._ring("paused.shm", 6, closed=False).path
        with self.assertLogs("trajectdb_dlpack", "WARNING") as logs:
            source = dlp.TrajectDbGrainSource(ring_path=ring, timeout_s=0.05)
        self.assertEqual(len(source), 6)
        self.assertEqual(len(logs.output), 1)
        self.assertIn(ring, logs.output[0])
        self.assertIn("timeout", logs.output[0])


if __name__ == "__main__":
    unittest.main()
