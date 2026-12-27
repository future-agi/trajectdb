"""Unit tests for Python SDK reliability, concurrency, DLPack, and packaging behavior."""

from __future__ import annotations

import asyncio
import contextvars
import gc
import http.server
import importlib.util
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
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

            outage.clear()
            bp.flush(timeout=5.0)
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
        try:
            import numpy as np  # noqa: F401
        except ImportError:
            self.skipTest("numpy not installed")
        stream = _make_tdbdl1_stream(24)
        old_thresh = gc.get_threshold()
        gc.set_threshold(1)
        try:
            ds = dlp.TrajectDbRlvrIterableDataset(stream_bytes=stream, framework="numpy")
            count = 0
            for batch in ds:
                box = [batch]
                box.append(box)
                del box, batch
                count += 1
            gc.collect()
            self.assertEqual(count, 24)
            self.assertEqual(dlp.active_dlpack_exports(), 0)
        finally:
            gc.set_threshold(*old_thresh)

    def test_rlvr_dataset_enforces_rank_and_world_size_for_local_files_and_bytes(self):
        stream = _make_tdbdl1_stream(12, rank=0, world_size=1)
        seen = []
        for r in range(4):
            ds = dlp.TrajectDbRlvrIterableDataset(stream_bytes=stream, rank=r, world_size=4)
            seqs = []
            for b in ds:
                seqs.append(b.batch_seq)
                b.release()
            self.assertEqual(len(seqs), 3)
            seen.extend(seqs)
        self.assertEqual(sorted(seen), list(range(12)))

        rank2_stream = _make_tdbdl1_stream(4, rank=2, world_size=4)
        ds_wrong = dlp.TrajectDbRlvrIterableDataset(stream_bytes=rank2_stream, rank=0, world_size=4)
        with self.assertRaises(ValueError):
            for b in ds_wrong:
                b.release()

    def test_ray_datasource_tasks_only_capture_own_slice_or_file_path(self):
        stream = _make_tdbdl1_stream(16, payload_ints=2048)
        with tempfile.NamedTemporaryFile(suffix=".tdbdl1", delete=False) as tf:
            tf.write(stream)
            path = tf.name
        try:
            ds_file = dlp.TrajectDbRayDatasource(stream_path=path)
            tasks = ds_file.get_read_tasks(4)
            self.assertEqual(len(tasks), 4)
            total_frames = 0
            for t in tasks:
                freevars = dict(zip(t.read_fn.__code__.co_freevars, [c.cell_contents for c in (t.read_fn.__closure__ or ())]))
                self.assertNotIn("self", freevars)
                self.assertNotIn("raw", freevars)
                for b in t():
                    total_frames += 1
                    b.release()
            self.assertEqual(total_frames, 16)

            ds_bytes = dlp.TrajectDbRayDatasource(stream_bytes=stream)
            btasks = ds_bytes.get_read_tasks(4)
            for t in btasks:
                freevars = dict(zip(t.read_fn.__code__.co_freevars, [c.cell_contents for c in (t.read_fn.__closure__ or ())]))
                self.assertNotIn("self", freevars)
                chunk = freevars.get("chunk_bytes", b"")
                self.assertEqual(len(chunk), t.metadata["size_bytes"])
                self.assertLess(len(chunk), len(stream) // 2)
        finally:
            os.unlink(path)

    def test_torch_trajectory_dataset_shards_by_worker_info(self):
        rows = [[i, f"s{i}", "t1"] for i in range(10)]

        class FakeClient:
            def query(self, sql):
                return {"columns": ["start_ns", "span_id", "trace_id"], "rows": rows}

        ds = trajectdb.TorchTrajectoryDataset(FakeClient(), "SELECT start_ns, span_id, trace_id FROM spans LIMIT 10")
        all_sharded = []
        for wid in range(3):
            with patch.object(trajectdb, "_torch_worker_shard", return_value=(wid, 3)):
                all_sharded.extend([r["span_id"] for r in ds])
        self.assertEqual(sorted(all_sharded), sorted(f"s{i}" for i in range(10)))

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
            # 1. Per-rank ring list already selected for rank 2 across 2 DataLoader workers:
            #    must NOT double-shard across world_size=4.
            opened.clear()
            for wid in range(2):
                ds = dlp.TrajectDbRlvrIterableDataset(
                    ring_path=["/dev/shm/r2_w0.ring", "/dev/shm/r2_w1.ring"],
                    rank=2,
                    world_size=4,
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

            # 3. Full global ring list covering all ranks x workers is sharded cleanly.
            opened.clear()
            global_rings = [f"/dev/shm/ring_{i}.ring" for i in range(4)]
            for r in range(2):
                for wid in range(2):
                    ds = dlp.TrajectDbRlvrIterableDataset(
                        ring_path=global_rings,
                        rank=r,
                        world_size=2,
                        _worker_info_override=(wid, 2),
                    )
                    list(ds)
            self.assertEqual(opened, global_rings)

            # 4. Empty list, insufficient worker rings, or missing dict entry raises ValueError.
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
                        rank=0,
                        world_size=2,
                        _worker_info_override=(1, 2),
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


if __name__ == "__main__":
    unittest.main()
