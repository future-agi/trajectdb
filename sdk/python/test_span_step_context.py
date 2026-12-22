"""Verify span context step_index resets across independent top-level traces."""
import unittest

from trajectdb import TrajectClient, _current_span_id, _current_step, _current_trace_id


class _CaptureClient(TrajectClient):
    def __init__(self, *, fail_export_exc=None):
        self.batch_processor = None
        self._sync_failed_spans = 0
        self._on_export_error = None
        self.records = []
        self._fail_export_exc = fail_export_exc

    def ingest_span(self, rec):
        self.records.append(dict(rec))
        if self._fail_export_exc is not None:
            raise self._fail_export_exc


class SpanStepContextTest(unittest.TestCase):
    def test_independent_traces_start_at_zero_and_preserve_nested_order(self):
        client = _CaptureClient()

        for _ in range(3):
            with client.span("root"):
                with client.span("child1"):
                    pass
                with client.span("child2"):
                    pass
            with client.span("next_root"):
                pass

        observed = [(r["name"], r["step_index"]) for r in client.records]
        expected_cycle = [
            ("child1", 1),
            ("child2", 2),
            ("root", 0),
            ("next_root", 0),
        ]
        self.assertEqual(observed, expected_cycle * 3)
        self.assertIsNone(_current_trace_id.get())
        self.assertIsNone(_current_span_id.get())
        self.assertEqual(_current_step.get(), 0)

    def test_deeply_nested_spans_increment_monotonically_within_trace(self):
        client = _CaptureClient()

        with client.span("root"):
            with client.span("child1"):
                with client.span("grandchild1"):
                    pass
            with client.span("child2"):
                pass
        with client.span("second_trace_root"):
            with client.span("second_trace_child"):
                pass

        by_name = {r["name"]: r["step_index"] for r in client.records}
        self.assertEqual(
            by_name,
            {
                "root": 0,
                "child1": 1,
                "grandchild1": 2,
                "child2": 3,
                "second_trace_root": 0,
                "second_trace_child": 1,
            },
        )

    def test_step_context_resets_when_export_raises_exception(self):
        failing = _CaptureClient(fail_export_exc=RuntimeError("export boom"))
        with failing.span("root"):
            with failing.span("child"):
                pass

        healthy = _CaptureClient()
        with healthy.span("fresh_root"):
            pass

        self.assertEqual([(r["name"], r["step_index"]) for r in healthy.records], [("fresh_root", 0)])
        self.assertEqual(_current_step.get(), 0)

    def test_step_context_resets_when_export_raises_base_exception(self):
        class _FatalExportError(BaseException):
            pass

        failing = _CaptureClient(fail_export_exc=_FatalExportError("abort"))
        with self.assertRaises(_FatalExportError):
            with failing.span("root"):
                with failing.span("child"):
                    pass

        self.assertIsNone(_current_trace_id.get())
        self.assertIsNone(_current_span_id.get())
        self.assertEqual(_current_step.get(), 0)

        healthy = _CaptureClient()
        with healthy.span("after_fatal"):
            pass
        self.assertEqual([(r["name"], r["step_index"]) for r in healthy.records], [("after_fatal", 0)])

    def test_step_context_resets_when_span_body_raises(self):
        client = _CaptureClient()
        with self.assertRaises(ValueError):
            with client.span("failing_root"):
                with client.span("child"):
                    pass
                raise ValueError("work failed")

        with client.span("next_root"):
            pass

        by_name = {r["name"]: r["step_index"] for r in client.records}
        self.assertEqual(by_name, {"child": 1, "failing_root": 0, "next_root": 0})
        self.assertEqual(_current_step.get(), 0)


if __name__ == "__main__":
    unittest.main()
