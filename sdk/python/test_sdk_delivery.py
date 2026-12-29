"""End-to-end request and context checks using an in-process HTTP peer."""

import asyncio
import base64
import concurrent.futures
import contextvars
import http.server
import json
import threading
import unittest
import urllib.parse

import trajectdb
import trajectdb_dlpack as dlp


def worker_cursor(rank, world_size, seq):
    payload = json.dumps({
        "v": 1, "epoch": 0, "rank": rank, "world_size": world_size,
        "seq_cursor": seq, "groups_consumed": seq, "seed": 0, "tenant_id": "alpha",
        "min_policy_version": 0, "partition_fingerprint": 0,
    }).encode()
    crc = dlp.crc32c_append(dlp.crc32c(b"TDBCUR01."), payload)
    return f"TDBCUR01.{base64.b64encode(payload).decode()}.{crc:08x}"


class DeliveryTests(unittest.TestCase):
    def setUp(self):
        self.requests = []
        self.received = []
        self.reply = {"updated_count": 1}
        # Optional rule for span batches: rows -> 403 error text, "drop" to lose the reply, or None.
        self.refuse = None
        test = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def send_body(self, body, status=200):
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                if self.path.startswith("/api/v1/alerts/stream"):
                    self.send_body('data: {"id":"a\u2028b\u2029c\u0085d"}\r\ndata: {"id":"ok"}\r\n'.encode())
                    return
                params = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
                rank, world = int(params["rank"][0]), int(params["world_size"][0])
                seq = int(params.get("cursor") == [worker_cursor(rank, world, 1)])
                self.send_body(json.dumps([{
                    "batch_seq": seq, "cursor_token": worker_cursor(rank, world, seq + 1)
                }]).encode())

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                test.requests.append((self.path, self.headers.get("Idempotency-Key"), body))
                if self.path == "/api/v1/spans/batch":
                    verdict = test.refuse(body["spans"]) if test.refuse else None
                    if verdict == "drop":
                        self.close_connection = True
                        return
                    if verdict:
                        self.send_body(json.dumps({"error": verdict}).encode(), 403)
                        return
                    if any(row.get("name") == "invalid" for row in body["spans"]):
                        self.send_body(b'{"error":"invalid span"}', 400)
                        return
                    test.received.extend(body["spans"])
                self.send_body(json.dumps(test.reply).encode())

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = "http://127.0.0.1:%d" % server.server_port
        thread = threading.Thread(target=server.serve_forever, args=(0.01,))
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)

    def test_priority_route_and_confirmation(self):
        for suffix in ("", "/?batch_size=8&seed=42#stream"):
            ds = dlp.TrajectDbRlvrIterableDataset(
                endpoint=self.url + "/gateway/api/v1/training/grpo/stream" + suffix,
                tenant_id="alpha",
            )
            self.reply = {"updated_count": 1, "tenant_id": "alpha"}
            self.assertEqual(ds.update_priorities([17], [0.5]), self.reply)
            path, _, body = self.requests[-1]
            self.assertEqual(path, "/gateway/api/v1/training/per/priorities")
            self.assertEqual(body["sample_ids"], [17])
            self.assertEqual(body["tenant_id"], "alpha")
        for self.reply in ({"batches": []}, {"updated_count": False}, {"updated_count": 0}):
            with self.assertRaisesRegex(ValueError, "updated_count"):
                ds.update_priorities([17], [0.5])
        custom = dlp.TrajectDbRlvrIterableDataset(
            endpoint=ds.endpoint, priority_endpoint=self.url + "/custom?x=1"
        )
        self.reply = {"accepted": True, "tenant_id": "default"}
        self.assertEqual(custom.update_priorities([17], [0.5]), self.reply)
        self.assertEqual(self.requests[-1][0], "/custom?x=1")

    def test_http_checkpoint_restores_only_in_same_worker(self):
        for worker in range(2):
            opts = dict(endpoint=self.url + "/api/v1/training/grpo/stream",
                        tenant_id="alpha", rank=1, world_size=3, _worker_info_override=(worker, 2))
            ds = dlp.TrajectDbRlvrIterableDataset(**opts)
            self.assertEqual(next(iter(ds))["batch_seq"], 0)
            state = ds.state_dict()
            self.assertEqual((state["rank"], state["world_size"]), (1, 3))
            restored = dlp.TrajectDbRlvrIterableDataset(**opts)
            restored.load_state_dict(state)
            self.assertEqual(next(iter(restored))["batch_seq"], 1)
            resumed = dlp.TrajectDbRlvrIterableDataset(**opts, cursor=state["cursor"])
            self.assertEqual(next(iter(resumed))["batch_seq"], 1)
            for other in [(1 - worker, 2), (worker, 3)]:
                wrong = dlp.TrajectDbRlvrIterableDataset(**dict(opts, _worker_info_override=other))
                with self.assertRaises(ValueError):
                    wrong.load_state_dict(state)

    def test_concurrent_steps_share_one_trace(self):
        client = trajectdb.TrajectClient(self.url, batch_export=False)
        self.addCleanup(client.close)
        records = []
        client.ingest_span = records.append

        @client.trace_tool("tool")
        async def tool():
            await asyncio.sleep(0)

        def sync_tool():
            with client.span("thread"):
                pass

        async def run():
            with client.span("root"):
                await asyncio.gather(*(tool() for _ in range(4)))
                with concurrent.futures.ThreadPoolExecutor(2) as pool:
                    tasks = [pool.submit(contextvars.copy_context().run, sync_tool) for _ in range(4)]
                    for task in tasks:
                        task.result()
                with client.span("last"):
                    pass

        asyncio.run(run())
        self.assertEqual(sorted(r["step_index"] for r in records), list(range(10)))
        self.assertEqual(records[-2]["step_index"], 9)
        self.assertEqual({r["parent_span_id"] for r in records[:-1]}, {records[-1]["span_id"]})
        with client.span("another root"):
            pass
        self.assertEqual(records[-1]["step_index"], 0)

    def test_alert_data_preserves_unicode_separators(self):
        client = trajectdb.TrajectClient(self.url)
        self.addCleanup(client.close)
        self.assertEqual(client.stream_alerts(), [{"id": "a\u2028b\u2029c\u0085d"}, {"id": "ok"}])

    def test_batch_reports_only_rejected_rows(self):
        failed = []
        client = trajectdb.TrajectClient(
            self.url, batch_export=True, batch_flush_secs=60,
            on_export_error=lambda rows, exc: failed.extend(row["name"] for row in rows),
        )
        self.addCleanup(client.close)
        bp = client.batch_processor
        for name, value in [("before", 1), ("nan", float("nan")), ("middle", 2),
                            ("invalid", 3), ("after", 4), ("inf", float("inf")), ("end", 5)]:
            bp.enqueue({"name": name, "attributes": {"value": value}})
        bp.flush(timeout=5)
        self.assertEqual([r["name"] for r in self.received], ["before", "middle", "after", "end"])
        self.assertCountEqual(failed, ["nan", "invalid", "inf"])
        self.assertEqual((bp.exported_spans, bp.failed_spans), (4, 3))

    def _export_ten(self, refuse, **options):
        """Export nine rows of project `a` and one of `b`; return processor and callbacks."""
        self.requests.clear()
        self.received.clear()
        self.refuse = refuse
        reported = []
        client = trajectdb.TrajectClient(
            self.url, batch_export=True, batch_flush_secs=60, backoff_base_secs=0.01,
            on_export_error=lambda rows, exc: reported.append([row["project_id"] for row in rows]),
            **options,
        )
        self.addCleanup(client.close)
        for i in range(10):
            client.batch_processor.enqueue({"name": f"span-{i}", "project_id": "b" if i == 6 else "a"})
        client.batch_processor.flush(timeout=5)
        return client.batch_processor, reported

    POLICY_TEXTS = (
        "Permission denied: cross-tenant span write rejected: project_id='b' violates policy "
        "'project_id=a' for role 'r'",
        "forbidden: cross-tenant span write rejected (project_id='b' not permitted for role 'r')",
        "forbidden: role 'r' must specify project_id on span write",
        "Permission denied: geo_residency_violation: tenant 'b' (EU) forbids write to region 'us'",
    )

    def test_batch_isolates_one_span_refused_by_a_policy(self):
        for text in self.POLICY_TEXTS:
            with self.subTest(text=text):
                bp, reported = self._export_ten(
                    lambda rows: text if any(r["project_id"] == "b" for r in rows) else None
                )
                self.assertEqual((bp.exported_spans, bp.failed_spans), (9, 1))
                self.assertEqual(reported, [["b"]])
                self.assertEqual({r["project_id"] for r in self.received}, {"a"})

    def test_batch_isolates_a_policy_refusal_after_a_lost_reply(self):
        def refuse(rows):
            if len(self.requests) == 1:
                return "drop"
            return self.POLICY_TEXTS[0] if any(r["project_id"] == "b" for r in rows) else None

        bp, reported = self._export_ten(refuse, max_retries=1)
        self.assertEqual((bp.exported_spans, bp.failed_spans), (9, 1))
        self.assertEqual(reported, [["b"]])

    def test_batch_does_not_split_when_the_key_is_refused(self):
        for text in (
            "role 'r' lacks WRITE privilege on spans",
            "cross-tenant span write rejected: unknown role 'r'",
            "cross-tenant span write rejected: invalid trace_id policy for role 'r'",
        ):
            with self.subTest(text=text):
                bp, reported = self._export_ten(lambda rows: text)
                self.assertEqual((bp.exported_spans, bp.failed_spans, len(self.requests)), (0, 10, 1))
                self.assertEqual([len(rows) for rows in reported], [10])

    def test_caller_write_keys_reach_server_unchanged(self):
        client = trajectdb.TrajectClient(self.url)
        self.addCleanup(client.close)
        client.ingest_span({"name": "one"}, idempotency_key="one")
        client.ingest_spans([{"name": "two"}], idempotency_key="two")
        client.query("CREATE TABLE test (x INT)", idempotency_key="three")
        self.assertEqual([r[1] for r in self.requests], ["one", "two", "three"])
        for bad in ("", "x" * 257, " key", "k\n", "é", 1):
            with self.assertRaises(ValueError):
                client.ingest_span({}, idempotency_key=bad)
        self.assertEqual(len(self.requests), 3)


if __name__ == "__main__":
    unittest.main()
