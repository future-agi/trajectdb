#!/usr/bin/env python3
"""Unit tests for fail-closed validation in deploy/sandbox/run_full_sandbox_validation.py."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import re
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple
from unittest import mock

HARNESS_PY = Path(__file__).resolve().parent / "run_full_sandbox_validation.py"
_spec = importlib.util.spec_from_file_location("run_full_sandbox_validation", HARNESS_PY)
assert _spec is not None and _spec.loader is not None
harness = importlib.util.module_from_spec(_spec)
sys.modules["run_full_sandbox_validation"] = harness
_spec.loader.exec_module(harness)

# Sentinel PID strictly above Linux PID_MAX_LIMIT (4,194,304) and macOS PID max (99,999).
_FAKE_SENTINEL_PID = 999_999_999


class _FakeProc:
    """Minimal Popen stand-in for testing Gate A and Gate F without spawning binaries."""

    def __init__(self, pid: int = _FAKE_SENTINEL_PID, returncode: Optional[int] = None) -> None:
        self.pid = pid
        self.returncode = returncode

    def poll(self) -> Optional[int]:
        return self.returncode

    def wait(self, timeout: Optional[float] = None) -> int:
        if self.returncode is None:
            self.returncode = 0
        return self.returncode

    def send_signal(self, _sig: int) -> None:
        self.returncode = 0

    def kill(self) -> None:
        self.returncode = -9


@contextlib.contextmanager
def _no_os_signals(sandbox: Any) -> Iterator[None]:
    """Ensure mocked _FakeProc instances can never trigger OS process-group signals."""

    def _safe_stop_proc(proc: Any, hard: bool = False) -> None:
        if proc.returncode is None:
            proc.returncode = -9 if hard else 0

    def _forbid_signal(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("Unit test attempted to send an OS signal to a fake process")

    with mock.patch.object(sandbox, "stop_proc", side_effect=_safe_stop_proc), mock.patch.object(
        harness.SandboxManager, "_signal_process_group", side_effect=_forbid_signal
    ):
        yield


def _make_fake_binary(directory: Path, marker_file: Optional[Path] = None) -> Path:
    """Create an executable stub binary that answers `--version` and fails on other commands."""
    bin_path = directory / "fake_trajectdb"
    marker_line = f'echo "$@" >> "{marker_file}"\n' if marker_file is not None else ""
    bin_path.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = "--version" ]; then\n'
        '  echo "trajectdb 0.0.0-test"\n'
        "  exit 0\n"
        "fi\n"
        f"{marker_line}"
        "exit 1\n",
        encoding="utf-8",
    )
    bin_path.chmod(bin_path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return bin_path


def _default_sql_response(sql: str) -> Dict[str, Any]:
    upper = sql.upper()
    if upper.startswith("CHECK TABLE"):
        return {
            "columns": ["part_name", "is_passed", "rows", "bytes", "message"],
            "rows": [["part_0001", True, 10, 1024, "ok"]],
        }
    return {"columns": ["count"], "rows": [[1]]}


class _GateFStore:
    """The server side of a mocked Gate F: keeps what the harness posts and answers its count queries."""

    def __init__(self, count_override: Optional[Callable[..., Optional[int]]] = None) -> None:
        self.spans: List[Dict[str, Any]] = []
        self._override = count_override

    def post(self, payload: List[Dict[str, Any]]) -> None:
        self.spans.extend(payload)

    def answer(self, sql: str, kwargs: Dict[str, Any]) -> Dict[str, Any]:
        needle = re.search(r"SEARCH_TEXT\('([^']+)'\)", sql)
        tag = re.search(r"name LIKE 'soak_%(_\w+)'", sql)
        model = re.search(r"model = '([^']+)'", sql)
        if needle:
            count = sum(needle.group(1) in span["output_text"] for span in list(self.spans))
        elif tag:
            count = sum(span["name"].endswith(tag.group(1)) for span in list(self.spans))
        elif model:
            count = sum(span["model"] == model.group(1) for span in list(self.spans))
        elif "FROM soak_events" in sql:
            count = 1
        else:
            raise AssertionError(f"the store does not know this count query: {sql}")
        if self._override is not None:
            changed = self._override(sql, count, **kwargs)
            count = count if changed is None else changed
        if model:
            return {"columns": ["model", "n", "sum(input_tokens)"], "rows": [[model.group(1), count, 0]] if count else []}
        return {"columns": ["n"], "rows": [[count]]}


class TestGateSelectionFailClosed(unittest.TestCase):
    def test_empty_gates_flag_exits_with_code_2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_bin = _make_fake_binary(root)
            report_base = root / "empty-gates-report"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(HARNESS_PY),
                    "--bin",
                    str(fake_bin),
                    "--gates",
                    "",
                    "--report",
                    str(report_base),
                ],
                capture_output=True,
                text=True,
                timeout=30.0,
            )
            self.assertEqual(
                proc.returncode,
                2,
                f"--gates '' must exit 2; stdout={proc.stdout!r}, stderr={proc.stderr!r}",
            )
            json_report = Path(f"{report_base}.json")
            if json_report.exists():
                data = json.loads(json_report.read_text(encoding="utf-8"))
                self.assertFalse(data.get("all_passed", True))

    def test_whitespace_and_separator_only_gates_exit_with_code_2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_bin = _make_fake_binary(root)
            for bad_gates in ("   ", ",", ",,,", " , , "):
                with self.subTest(gates=bad_gates):
                    proc = subprocess.run(
                        [
                            sys.executable,
                            str(HARNESS_PY),
                            "--bin",
                            str(fake_bin),
                            "--gates",
                            bad_gates,
                        ],
                        capture_output=True,
                        text=True,
                        timeout=30.0,
                    )
                    self.assertEqual(
                        proc.returncode,
                        2,
                        f"--gates {bad_gates!r} must exit 2; stdout={proc.stdout!r}, stderr={proc.stderr!r}",
                    )

    def test_unknown_gate_token_rejected_before_running_earlier_gates(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            marker = root / "invoked.log"
            fake_bin = _make_fake_binary(root, marker_file=marker)
            proc = subprocess.run(
                [
                    sys.executable,
                    str(HARNESS_PY),
                    "--bin",
                    str(fake_bin),
                    "--gates",
                    "A,Z",
                ],
                capture_output=True,
                text=True,
                timeout=30.0,
            )
            self.assertEqual(proc.returncode, 2)
            combined = f"{proc.stdout}\n{proc.stderr}"
            self.assertIn("Z", combined)
            self.assertFalse(
                marker.exists(),
                "Unknown gate token must be rejected before executing earlier gates",
            )

    def test_cluster_url_rejects_explicit_non_f_gates_with_code_2(self) -> None:
        for bad_gates in ("A", "A,F", "B,C", ""):
            with self.subTest(gates=bad_gates):
                proc = subprocess.run(
                    [
                        sys.executable,
                        str(HARNESS_PY),
                        "--cluster-url",
                        "http://127.0.0.1:4318",
                        "--cluster-health-url",
                        "http://127.0.0.1:8081",
                        "--gates",
                        bad_gates,
                    ],
                    capture_output=True,
                    text=True,
                    timeout=30.0,
                )
                self.assertEqual(
                    proc.returncode,
                    2,
                    f"--cluster-url --gates {bad_gates!r} must exit 2; stderr={proc.stderr!r}",
                )

    def test_parse_selected_gates_and_evaluate_suite_passed(self) -> None:
        self.assertEqual(harness.parse_selected_gates("a, b, B"), ["A", "B"])
        self.assertEqual(
            harness.parse_selected_gates("A,B,C,D,E,F,G"),
            ["A", "B", "C", "D", "E", "F", "G"],
        )
        for bad in ("", "   ", ",,,", "A,Z", "A;B"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    harness.parse_selected_gates(bad)

        self.assertFalse(harness.evaluate_suite_passed([]))
        ok = harness.GateResult(gate="A", title="A", passed=True, duration_secs=0.1)
        fail = harness.GateResult(gate="B", title="B", passed=False, duration_secs=0.1, error="boom")
        self.assertTrue(harness.evaluate_suite_passed([ok]))
        self.assertFalse(harness.evaluate_suite_passed([ok, fail]))


class TestGateAMigrationsFailClosed(unittest.TestCase):
    def test_empty_migrations_dir_fails_gate_a_explicitly(self) -> None:
        sandbox = harness.SandboxManager()
        try:
            empty_dir = sandbox.subdir("empty_migrations")
            fake_bin = sandbox.root_dir / "fake_bin"
            fake_bin.write_text("", encoding="utf-8")

            ok_cli = subprocess.CompletedProcess(args=[], returncode=0, stdout="ok", stderr="")
            with _no_os_signals(sandbox), mock.patch.object(
                sandbox, "spawn", return_value=(_FakeProc(), sandbox.root_dir / "a.log")
            ) as mock_spawn, mock.patch.object(
                harness, "wait_for_health"
            ), mock.patch.object(
                harness, "run_cli", return_value=ok_cli
            ):
                res = harness.run_gate_a(sandbox, fake_bin, empty_dir, used_builtin=False)

            self.assertFalse(res.passed)
            self.assertEqual(res.metrics.get("migration_files_discovered"), 0)
            self.assertIsNotNone(res.error)
            self.assertIn("no .sql", (res.error or "").lower())
            self.assertNotIn("list index out of range", (res.error or "").lower())
            mock_spawn.assert_not_called()
        finally:
            sandbox.cleanup()

    def test_nested_dotfiles_and_dir_named_sql_fail_gate_a_explicitly(self) -> None:
        sandbox = harness.SandboxManager()
        try:
            bad_dir = sandbox.subdir("misconfigured_migrations")
            (bad_dir / ".hidden.sql").write_text("CREATE TABLE t (id Int64) ENGINE=Memory;\n", encoding="utf-8")
            (bad_dir / ".sql").write_text("CREATE TABLE t0 (id Int64) ENGINE=Memory;\n", encoding="utf-8")
            (bad_dir / "README.txt").write_text("not sql\n", encoding="utf-8")
            nested = bad_dir / "nested"
            nested.mkdir()
            (nested / "002_nested.sql").write_text("CREATE TABLE t2 (id Int64) ENGINE=Memory;\n", encoding="utf-8")
            (bad_dir / "003_subdir.sql").mkdir()
            fake_bin = sandbox.root_dir / "fake_bin"
            fake_bin.write_text("", encoding="utf-8")

            ok_cli = subprocess.CompletedProcess(args=[], returncode=0, stdout="ok", stderr="")
            with _no_os_signals(sandbox), mock.patch.object(
                sandbox, "spawn", return_value=(_FakeProc(), sandbox.root_dir / "a.log")
            ) as mock_spawn, mock.patch.object(
                harness, "wait_for_health"
            ), mock.patch.object(
                harness, "run_cli", return_value=ok_cli
            ):
                res = harness.run_gate_a(sandbox, fake_bin, bad_dir, used_builtin=False)

            self.assertFalse(res.passed)
            self.assertEqual(res.metrics.get("migration_files_discovered"), 0)
            self.assertIn("no .sql", (res.error or "").lower())
            mock_spawn.assert_not_called()
        finally:
            sandbox.cleanup()

    def test_discover_sql_migrations_matches_binary_loader_rules(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "001_INIT.SQL").write_text("SELECT 1;\n", encoding="utf-8")
            (d / "002_spans.sql").write_text("SELECT 2;\n", encoding="utf-8")
            (d / ".ignored.sql").write_text("SELECT 3;\n", encoding="utf-8")
            (d / ".sql").write_text("SELECT 4;\n", encoding="utf-8")
            (d / "dir.sql").mkdir()
            sub = d / "sub"
            sub.mkdir()
            (sub / "003_nested.sql").write_text("SELECT 5;\n", encoding="utf-8")

            found = [p.name for p in harness.discover_sql_migrations(d)]
            self.assertEqual(found, ["001_INIT.SQL", "002_spans.sql"])

    def test_empty_migrations_dir_cli_writes_failed_gate_a_report(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_bin = _make_fake_binary(root)
            empty_dir = root / "empty_migs"
            empty_dir.mkdir()
            report_base = root / "gate-a-empty-report"

            proc = subprocess.run(
                [
                    sys.executable,
                    str(HARNESS_PY),
                    "--bin",
                    str(fake_bin),
                    "--gates",
                    "A",
                    "--migrations-dir",
                    str(empty_dir),
                    "--report",
                    str(report_base),
                ],
                capture_output=True,
                text=True,
                timeout=30.0,
            )
            self.assertEqual(proc.returncode, 1)
            json_path = Path(f"{report_base}.json")
            self.assertTrue(json_path.is_file(), f"Expected JSON report at {json_path}")
            report = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertFalse(report["all_passed"])
            self.assertEqual(report["total_gates"], 1)
            self.assertEqual(report["passed_gates"], 0)
            gate_a = report["gates"][0]
            self.assertEqual(gate_a["gate"], "A")
            self.assertFalse(gate_a["passed"])
            self.assertEqual(gate_a["metrics"]["migration_files_discovered"], 0)
            self.assertIn("no .sql", (gate_a["error"] or "").lower())

    def test_gate_a_positive_control_passes_with_sql_files(self) -> None:
        sandbox = harness.SandboxManager()
        try:
            mig_dir = sandbox.subdir("valid_migrations")
            (mig_dir / "001_spans.sql").write_text("CREATE TABLE spans (id Int64);\n", encoding="utf-8")
            (mig_dir / "002_items.sql").write_text("CREATE TABLE trajectory_items (id Int64);\n", encoding="utf-8")
            fake_bin = sandbox.root_dir / "fake_bin"
            fake_bin.write_text("", encoding="utf-8")

            def fake_run_cli(_bin: Path, cli_args: List[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
                if "gate_a_drifted_migrations" in " ".join(cli_args):
                    return subprocess.CompletedProcess(args=cli_args, returncode=1, stdout="", stderr="drift")
                return subprocess.CompletedProcess(args=cli_args, returncode=0, stdout="ok", stderr="")

            def fake_sql(_url: str, sql: str, **_kwargs: Any) -> Dict[str, Any]:
                if "FROM system.tables" in sql:
                    return {
                        "columns": ["name"],
                        "rows": [
                            ["spans"],
                            ["traces"],
                            ["trace_sessions"],
                            ["spans_per_session"],
                            ["trajectory_items"],
                        ],
                    }
                if "FROM system.columns" in sql:
                    return {
                        "columns": ["table", "name", "type"],
                        "rows": [["spans", f"c{i}", "String"] for i in range(16)],
                    }
                if "FROM system.migrations" in sql:
                    return {
                        "columns": ["version", "name", "checksum"],
                        "rows": [
                            ["001_spans", "spans", "a" * 64],
                            ["002_items", "items", "b" * 64],
                        ],
                    }
                if sql.startswith("SHOW CREATE TABLE"):
                    return {"columns": ["statement"], "rows": [["CREATE TABLE trajectory_items (id Int64)"]]}
                if sql.startswith("SHOW CREATE DICTIONARY"):
                    return {"columns": ["statement"], "rows": [["CREATE DICTIONARY trace_dict (id UUID)"]]}
                if sql.startswith("SHOW CREATE VIEW"):
                    return {"columns": ["statement"], "rows": [["CREATE MATERIALIZED VIEW spans_per_session_mv AS SELECT 1"]]}
                return _default_sql_response(sql)

            with _no_os_signals(sandbox), mock.patch.object(
                sandbox, "spawn", return_value=(_FakeProc(), sandbox.root_dir / "a.log")
            ), mock.patch.object(
                harness, "wait_for_health"
            ), mock.patch.object(
                harness, "run_cli", side_effect=fake_run_cli
            ), mock.patch.object(
                harness, "http_json", return_value=(200, {"ok": True}, '{"ok":true}')
            ), mock.patch.object(
                harness, "sql_query", side_effect=fake_sql
            ):
                res = harness.run_gate_a(sandbox, fake_bin, mig_dir, used_builtin=False)

            self.assertTrue(res.passed, f"Expected Gate A positive control to pass, got error={res.error!r}")
            self.assertEqual(res.metrics["migration_files_discovered"], 2)
            self.assertEqual(res.metrics["system_migrations_count"], 2)
            self.assertTrue(res.metrics["drift_detection_caught"])
        finally:
            sandbox.cleanup()

    def test_empty_migrations_dir_fails_migration_gates_b_e_g_before_spawn(self) -> None:
        sandbox = harness.SandboxManager()
        try:
            empty_dir = sandbox.subdir("empty_migs_beg")
            fake_bin = sandbox.root_dir / "fake_bin"
            fake_bin.write_text("", encoding="utf-8")

            with _no_os_signals(sandbox), mock.patch.object(
                sandbox, "spawn", return_value=(_FakeProc(), sandbox.root_dir / "x.log")
            ) as mock_spawn:
                for gate_id, fn in (
                    ("B", harness.run_gate_b),
                    ("E", harness.run_gate_e),
                    ("G", harness.run_gate_g),
                ):
                    with self.subTest(gate=gate_id):
                        res = fn(sandbox, fake_bin, empty_dir)
                        self.assertFalse(res.passed)
                        self.assertIn("no .sql", (res.error or "").lower())
            mock_spawn.assert_not_called()
        finally:
            sandbox.cleanup()

    def test_verify_check_table_result_fail_closed(self) -> None:
        self.assertEqual(
            harness.verify_check_table_result(
                "spans",
                {"columns": ["part_name", "is_passed"], "rows": [["p1", True]]},
            ),
            1,
        )
        self.assertEqual(
            harness.verify_check_table_result(
                "spans",
                {"rows": [{"part_name": "p1", "is_passed": True}]},
            ),
            1,
        )
        # 0 rows must fail
        with self.assertRaisesRegex(RuntimeError, "0 rows"):
            harness.verify_check_table_result("spans", {"columns": ["part_name", "is_passed"], "rows": []})
        # Missing is_passed column must fail (list row)
        with self.assertRaisesRegex(RuntimeError, "missing `is_passed`"):
            harness.verify_check_table_result("spans", {"columns": ["part_name", "status"], "rows": [["p1", "ok"]]})
        # Missing is_passed key must fail (dict row)
        with self.assertRaisesRegex(RuntimeError, "missing `is_passed`"):
            harness.verify_check_table_result("spans", {"rows": [{"part_name": "p1", "status": "ok"}]})
        # Non-truthy is_passed values must fail
        for bad_val in (False, 0, "0", "false", "False", None, "unknown"):
            with self.subTest(bad_val=bad_val):
                with self.assertRaisesRegex(RuntimeError, "reported failure"):
                    harness.verify_check_table_result(
                        "spans",
                        {"columns": ["part_name", "is_passed"], "rows": [["p1", bad_val]]},
                    )


class TestRssSamplingHelpers(unittest.TestCase):
    def test_sample_rss_mb_rejects_zero_negative_and_invalid_values(self) -> None:
        for bad_out in ("0\n", "-12\n", "", "   \n", "not-an-int\n"):
            with self.subTest(out=bad_out):
                with mock.patch.object(subprocess, "check_output", return_value=bad_out):
                    self.assertIsNone(harness.sample_rss_mb(_FAKE_SENTINEL_PID))

        with mock.patch.object(subprocess, "check_output", side_effect=FileNotFoundError("no ps")):
            self.assertIsNone(harness.sample_rss_mb(_FAKE_SENTINEL_PID))

        with mock.patch.object(subprocess, "check_output", return_value="  102400 \n"):
            self.assertEqual(harness.sample_rss_mb(_FAKE_SENTINEL_PID), 100.0)

    def test_parse_prometheus_rss_mb_handles_formats_and_rejects_invalid(self) -> None:
        prom_bytes = (
            "# HELP process_resident_memory_bytes Resident memory size in bytes.\n"
            "# TYPE process_resident_memory_bytes gauge\n"
            "process_resident_memory_bytes 134217728\n"
        )
        self.assertEqual(harness.parse_prometheus_rss_mb(prom_bytes), 128.0)

        prom_labeled = (
            'trajectdb_memory_rss_bytes{role="coordinator",pod="c-0"} 268435456 1700000000000\n'
        )
        self.assertEqual(harness.parse_prometheus_rss_mb(prom_labeled), 256.0)

        prom_mb = "trajectdb_memory_rss_mb 312.5\n"
        self.assertEqual(harness.parse_prometheus_rss_mb(prom_mb), 312.5)

        self.assertEqual(
            harness.parse_prometheus_rss_mb('{"process_resident_memory_bytes": 104857600}'),
            100.0,
        )
        self.assertEqual(harness.parse_prometheus_rss_mb('{"rss_mb": 88.25}'), 88.25)

        for bad_text in (
            "",
            "trajectdb_component_ready 1\n",
            "process_resident_memory_bytes 0\n",
            "process_resident_memory_bytes -1024\n",
            "process_resident_memory_bytes NaN\n",
            "process_resident_memory_bytes +Inf\n",
            '{"rss_mb": 0}',
            '{"rss_mb": true}',
        ):
            with self.subTest(bad_text=bad_text):
                self.assertIsNone(harness.parse_prometheus_rss_mb(bad_text))

    def test_sample_cluster_rss_mb_never_sends_auth_headers_to_health_url(self) -> None:
        captured_requests: List[Any] = []

        class _DummyResp:
            status = 200

            def __enter__(self) -> "_DummyResp":
                return self

            def __exit__(self, *_exc: Any) -> None:
                return None

            def read(self) -> bytes:
                return b"process_resident_memory_bytes 134217728\n"

        def fake_urlopen(req: Any, timeout: float = 0.0) -> _DummyResp:
            captured_requests.append(req)
            return _DummyResp()

        with mock.patch.object(harness.urllib.request, "urlopen", side_effect=fake_urlopen):
            mb = harness.sample_cluster_rss_mb("http://trajectdb-sandbox-health:8081")

        self.assertEqual(mb, 128.0)
        self.assertEqual(len(captured_requests), 1)
        req = captured_requests[0]
        self.assertEqual(req.full_url, "http://trajectdb-sandbox-health:8081/metrics")
        header_names = {k.lower() for k, _ in req.header_items()}
        self.assertNotIn("authorization", header_names)
        self.assertNotIn("x-api-key", header_names)


class TestGateFFailClosed(unittest.TestCase):
    def _run_mocked_gate_f(
        self,
        *,
        sample_rss_side_effect: Any = None,
        http_json_side_effect: Any = None,
        sql_query_side_effect: Any = None,
        soak_secs: float = 0.3,
        writers: int = 1,
        readers: int = 1,
        max_rss_growth_mb: float = 512.0,
        cluster_url: Optional[str] = None,
        api_key: Optional[str] = None,
        cluster_health_url: Optional[str] = None,
        worker_join_timeout_secs: Optional[float] = None,
        rss_sample_interval_secs: float = 0.05,
        maintenance_interval_secs: Optional[float] = None,
        skip_rss_check: bool = False,
        count_override: Optional[Callable[..., Optional[int]]] = None,
        lose_batch: Optional[Callable[[List[Dict[str, Any]]], bool]] = None,
    ) -> Any:
        """Run Gate F against a store that counts the posted spans.

        The fakes of a test run first, because they may block or raise. `count_override(sql, count, **kwargs)`
        may change one answer, and `lose_batch(batch)` drops a batch that was acknowledged.
        """
        store = _GateFStore(count_override)
        sandbox = harness.SandboxManager()
        try:
            fake_bin = sandbox.root_dir / "fake_bin"
            fake_bin.write_text("", encoding="utf-8")
            fake_proc = _FakeProc(pid=_FAKE_SENTINEL_PID)
            http_fn = http_json_side_effect or (lambda *_a, **_kw: (200, {"ok": True}, '{"ok":true}'))
            sql_fn = sql_query_side_effect or (lambda _url, sql, **_kw: _default_sql_response(sql))

            def http_with_store(url: str, method: str, path: str, *args: Any, **kwargs: Any) -> Tuple[int, Any, str]:
                res = http_fn(url, method, path, *args, **kwargs)
                if res[0] == 200 and path == "/api/v1/spans/batch" and not (lose_batch and lose_batch(args[0])):
                    store.post(args[0])
                return res

            def sql_with_store(url: str, sql: str, **kwargs: Any) -> Dict[str, Any]:
                res = sql_fn(url, sql, **kwargs)
                return store.answer(sql, kwargs) if "count() AS n" in sql else res

            rss_fn = sample_rss_side_effect if sample_rss_side_effect is not None else (lambda _pid: 128.0)

            with _no_os_signals(sandbox), mock.patch.object(
                sandbox, "spawn", return_value=(fake_proc, sandbox.root_dir / "f.log")
            ), mock.patch.object(
                harness, "wait_for_health"
            ), mock.patch.object(
                harness, "wait_for_tcp_port"
            ), mock.patch.object(
                harness, "check_clickhouse_driver_available", return_value=(False, False)
            ), mock.patch.object(
                harness, "http_json", side_effect=http_with_store
            ), mock.patch.object(
                harness, "sql_query", side_effect=sql_with_store
            ), mock.patch.object(
                harness, "sample_rss_mb", side_effect=rss_fn
            ):
                return harness.run_gate_f(
                    sandbox,
                    fake_bin,
                    soak_secs=soak_secs,
                    writers=writers,
                    readers=readers,
                    max_rss_growth_mb=max_rss_growth_mb,
                    cluster_url=cluster_url,
                    api_key=api_key,
                    cluster_health_url=cluster_health_url,
                    worker_join_timeout_secs=worker_join_timeout_secs,
                    rss_sample_interval_secs=rss_sample_interval_secs,
                    maintenance_interval_secs=maintenance_interval_secs,
                    skip_native_tcp=True,
                    skip_rss_check=skip_rss_check,
                )
        finally:
            sandbox.cleanup()

    def test_gate_f_join_timeout_covers_max_op_and_slow_healthy_maintenance(self) -> None:
        self.assertGreaterEqual(harness.GATE_F_WORKER_JOIN_TIMEOUT_SECS, 35.0)
        self.assertGreaterEqual(
            harness.GATE_F_WORKER_JOIN_TIMEOUT_SECS,
            harness.GATE_F_MAX_WORKER_OP_TIMEOUT_SECS + 5.0,
        )

        maint_started = threading.Event()
        maint_extra_queries: List[str] = []
        seen_join_timeouts: List[Optional[float]] = []
        orig_join = threading.Thread.join

        def recording_join(self_th: threading.Thread, timeout: Optional[float] = None) -> None:
            seen_join_timeouts.append(timeout)
            orig_join(self_th, timeout=timeout)

        def slow_maint_sql(_url: str, sql: str, **_kwargs: Any) -> Dict[str, Any]:
            if threading.current_thread().name == "maintenance":
                if not maint_started.is_set():
                    maint_started.set()
                    # Stay in-flight past soak end (0.30s) to simulate a slow healthy
                    # maintenance query completing within the derived join budget.
                    time.sleep(0.35)
                else:
                    maint_extra_queries.append(sql)
            return _default_sql_response(sql)

        with mock.patch.object(threading.Thread, "join", recording_join):
            res = self._run_mocked_gate_f(
                sample_rss_side_effect=lambda _pid: 128.0,
                sql_query_side_effect=slow_maint_sql,
                soak_secs=0.3,
                rss_sample_interval_secs=0.05,
                maintenance_interval_secs=0.05,
                worker_join_timeout_secs=None,
            )

        self.assertTrue(maint_started.is_set(), "Expected maintenance_worker to run during soak")
        self.assertEqual(
            maint_extra_queries,
            [],
            f"maintenance_worker must check stop_event between queries; ran extra: {maint_extra_queries}",
        )
        self.assertTrue(res.passed, f"Slow healthy maintenance op must pass, got error={res.error!r}")
        self.assertEqual(res.metrics["hung_worker_count"], 0)
        self.assertTrue(
            any(t is not None and t >= 34.0 for t in seen_join_timeouts),
            f"Expected default join timeout >= 35s (>20s), saw {seen_join_timeouts}",
        )

    def test_gate_f_zero_rss_samples_fails_explicitly(self) -> None:
        res = self._run_mocked_gate_f(sample_rss_side_effect=lambda _pid: None)
        self.assertFalse(res.passed, "Gate F must fail when sample_rss_mb yields zero samples")
        self.assertEqual(res.metrics.get("rss_sample_count"), 0)
        self.assertEqual(res.metrics.get("rss_post_warmup_sample_count"), 0)
        self.assertIsNone(res.metrics.get("rss_steady_state_growth_mb"))
        self.assertIn("rss", (res.error or "").lower())

    def test_gate_f_single_rss_sample_fails_insufficient_post_warmup(self) -> None:
        calls = [0]

        def single_sample(_pid: int) -> Optional[float]:
            calls[0] += 1
            return 120.0 if calls[0] == 1 else None

        res = self._run_mocked_gate_f(sample_rss_side_effect=single_sample, soak_secs=0.3)
        self.assertFalse(res.passed)
        self.assertEqual(res.metrics.get("rss_sample_count"), 1)
        self.assertLess(res.metrics.get("rss_post_warmup_sample_count", 0), 2)
        self.assertIsNone(res.metrics.get("rss_steady_state_growth_mb"))
        self.assertIn("post-warmup", (res.error or "").lower())

    def test_gate_f_soak_secs_too_short_for_post_warmup_rss_fails(self) -> None:
        res = self._run_mocked_gate_f(
            sample_rss_side_effect=lambda _pid: 120.0,
            soak_secs=2.0,
            rss_sample_interval_secs=2.0,
        )
        self.assertFalse(res.passed)
        self.assertIn("post-warmup", (res.error or "").lower())

    def test_gate_f_hung_writer_thread_fails_explicitly_via_real_join_deadline(self) -> None:
        release_worker = threading.Event()
        blocked_worker = threading.Event()
        soak_write_calls = [0]
        call_lock = threading.Lock()

        def stalling_http_json(
            _url: str,
            _method: str,
            _path: str,
            payload: Optional[Any] = None,
            **_kwargs: Any,
        ) -> Tuple[int, Any, str]:
            is_soak_write = (
                isinstance(payload, list)
                and bool(payload)
                and isinstance(payload[0], dict)
                and str(payload[0].get("name", "")).startswith("soak_step_")
            )
            if is_soak_write:
                with call_lock:
                    soak_write_calls[0] += 1
                    n = soak_write_calls[0]
                if n >= 2:
                    blocked_worker.set()
                    release_worker.wait(timeout=10.0)
            return 200, {"ok": True}, '{"ok":true}'

        try:
            res = self._run_mocked_gate_f(
                sample_rss_side_effect=lambda _pid: 128.0,
                http_json_side_effect=stalling_http_json,
                soak_secs=0.35,
                rss_sample_interval_secs=0.05,
                worker_join_timeout_secs=0.15,
            )
        finally:
            release_worker.set()

        self.assertTrue(blocked_worker.is_set(), "Test setup expected writer worker to block")
        self.assertFalse(res.passed, "Gate F must fail when a writer thread is still alive after join")
        self.assertEqual(res.metrics.get("hung_worker_count"), 1)
        self.assertEqual(res.metrics.get("hung_workers"), ["http_writer_0"])
        self.assertIn("http_writer_0", res.error or "")

    def test_gate_f_hung_reader_thread_fails_explicitly_via_real_join_deadline(self) -> None:
        release_worker = threading.Event()
        blocked_worker = threading.Event()

        def stalling_sql_query(_url: str, sql: str, **_kwargs: Any) -> Dict[str, Any]:
            if "FROM soak_events" in sql:
                blocked_worker.set()
                release_worker.wait(timeout=10.0)
            return _default_sql_response(sql)

        try:
            res = self._run_mocked_gate_f(
                sample_rss_side_effect=lambda _pid: 128.0,
                sql_query_side_effect=stalling_sql_query,
                soak_secs=0.35,
                rss_sample_interval_secs=0.05,
                worker_join_timeout_secs=0.15,
            )
        finally:
            release_worker.set()

        self.assertTrue(blocked_worker.is_set(), "Test setup expected reader worker to block")
        self.assertFalse(res.passed, "Gate F must fail when a reader thread is still alive after join")
        self.assertEqual(res.metrics.get("hung_worker_count"), 1)
        self.assertEqual(res.metrics.get("hung_workers"), ["reader_0"])
        self.assertIn("reader_0", res.error or "")

    def test_gate_f_multiple_hung_workers_share_single_join_deadline(self) -> None:
        release_workers = threading.Event()
        writer_blocked = threading.Event()
        reader_blocked = threading.Event()
        soak_write_calls = [0]
        call_lock = threading.Lock()

        def stalling_http(
            _url: str,
            _method: str,
            _path: str,
            payload: Optional[Any] = None,
            **_kwargs: Any,
        ) -> Tuple[int, Any, str]:
            is_soak = (
                isinstance(payload, list)
                and bool(payload)
                and isinstance(payload[0], dict)
                and str(payload[0].get("name", "")).startswith("soak_step_")
            )
            if is_soak:
                with call_lock:
                    soak_write_calls[0] += 1
                    n = soak_write_calls[0]
                if n >= 2:
                    writer_blocked.set()
                    release_workers.wait(timeout=10.0)
            return 200, {"ok": True}, '{"ok":true}'

        def stalling_sql(_url: str, sql: str, **_kwargs: Any) -> Dict[str, Any]:
            if "FROM soak_events" in sql:
                reader_blocked.set()
                release_workers.wait(timeout=10.0)
            return _default_sql_response(sql)

        t0 = time.monotonic()
        try:
            res = self._run_mocked_gate_f(
                sample_rss_side_effect=lambda _pid: 128.0,
                http_json_side_effect=stalling_http,
                sql_query_side_effect=stalling_sql,
                soak_secs=0.35,
                rss_sample_interval_secs=0.05,
                worker_join_timeout_secs=0.15,
            )
        finally:
            release_workers.set()
        elapsed = time.monotonic() - t0

        self.assertTrue(writer_blocked.is_set() and reader_blocked.is_set())
        self.assertFalse(res.passed)
        self.assertEqual(res.metrics.get("hung_worker_count"), 2)
        self.assertEqual(res.metrics.get("hung_workers"), ["http_writer_0", "reader_0"])
        self.assertLess(elapsed, 2.0)

    def test_gate_f_cluster_mode_with_health_url_rss_passes_and_enforces_ceiling(self) -> None:
        # (a) Healthy cluster mode with --cluster-health-url exposing Prometheus RSS passes
        #     and never forwards the admin API key to the plaintext health URL.
        health_api_keys_seen: List[Optional[str]] = []

        def healthy_cluster_http(
            _url: str, method: str, path: str, *_args: Any, **kwargs: Any
        ) -> Tuple[int, Any, str]:
            if method == "GET" and path == "/metrics":
                health_api_keys_seen.append(kwargs.get("api_key"))
                body = "process_resident_memory_bytes 134217728\n"
                return 200, body, body
            return 200, {"ok": True}, '{"ok":true}'

        ok_res = self._run_mocked_gate_f(
            http_json_side_effect=healthy_cluster_http,
            soak_secs=0.3,
            rss_sample_interval_secs=0.05,
            cluster_url="https://127.0.0.1:4318",
            api_key="super-secret-admin-key",
            cluster_health_url="http://127.0.0.1:8081",
        )
        self.assertTrue(ok_res.passed, f"Expected cluster mode with RSS samples to pass, got error={ok_res.error!r}")
        self.assertEqual(ok_res.metrics["rss_source"], "cluster_health_url")
        self.assertGreaterEqual(ok_res.metrics["rss_post_warmup_sample_count"], 2)
        self.assertEqual(ok_res.metrics["rss_steady_state_growth_mb"], 0.0)
        self.assertTrue(health_api_keys_seen, "Expected health /metrics endpoint to be polled")
        self.assertTrue(
            all(k is None for k in health_api_keys_seen),
            f"Admin API key must never be sent to --cluster-health-url, got {health_api_keys_seen!r}",
        )

        # (b) Cluster mode whose /metrics RSS exceeds max_rss_growth_mb fails
        cluster_rss_calls = [0]

        def leaking_cluster_http(
            _url: str, method: str, path: str, *_args: Any, **_kwargs: Any
        ) -> Tuple[int, Any, str]:
            if method == "GET" and path == "/metrics":
                mb = 100 + 600 * cluster_rss_calls[0]
                cluster_rss_calls[0] += 1
                body = f"process_resident_memory_bytes {mb * 1024 * 1024}\n"
                return 200, body, body
            return 200, {"ok": True}, '{"ok":true}'

        leak_res = self._run_mocked_gate_f(
            http_json_side_effect=leaking_cluster_http,
            soak_secs=0.3,
            rss_sample_interval_secs=0.05,
            max_rss_growth_mb=512.0,
            cluster_url="http://127.0.0.1:4318",
            cluster_health_url="http://127.0.0.1:8081",
        )
        self.assertFalse(leak_res.passed)
        self.assertIn("rss stability bound exceeded", (leak_res.error or "").lower())

    def test_gate_f_cluster_mode_without_health_url_fails_explicitly(self) -> None:
        res = self._run_mocked_gate_f(
            soak_secs=0.3,
            rss_sample_interval_secs=0.05,
            cluster_url="http://127.0.0.1:4318",
            cluster_health_url=None,
        )
        self.assertFalse(res.passed, "Cluster mode without --cluster-health-url must fail explicitly")
        self.assertEqual(res.metrics.get("rss_sample_count"), 0)
        self.assertIsNone(res.metrics.get("rss_steady_state_growth_mb"))
        self.assertIn("--cluster-health-url", (res.error or "").lower())

    def test_gate_f_cluster_mode_health_url_zero_rss_samples_fails_explicitly(self) -> None:
        def no_rss_metrics_http(
            _url: str, method: str, path: str, *_args: Any, **_kwargs: Any
        ) -> Tuple[int, Any, str]:
            if method == "GET" and path == "/metrics":
                body = "trajectdb_component_ready{role=\"coordinator\"} 1\n"
                return 200, body, body
            return 200, {"ok": True}, '{"ok":true}'

        res = self._run_mocked_gate_f(
            http_json_side_effect=no_rss_metrics_http,
            soak_secs=0.3,
            rss_sample_interval_secs=0.05,
            cluster_url="http://127.0.0.1:4318",
            cluster_health_url="http://127.0.0.1:8081",
        )
        self.assertFalse(res.passed, "Cluster mode with 0 RSS samples from health endpoint must fail")
        self.assertEqual(res.metrics.get("rss_sample_count"), 0)
        self.assertIsNone(res.metrics.get("rss_steady_state_growth_mb"))
        self.assertIn("server exports no rss gauge — memory check not run", (res.error or "").lower())

    def test_gate_f_nonpositive_soak_secs_and_negative_max_rss_growth_fail(self) -> None:
        for bad_soak in (0, -5):
            with self.subTest(soak_secs=bad_soak):
                res = self._run_mocked_gate_f(soak_secs=bad_soak)
                self.assertFalse(res.passed)
                self.assertIn("soak_secs", (res.error or "").lower())

        neg_rss = self._run_mocked_gate_f(max_rss_growth_mb=-1.0)
        self.assertFalse(neg_rss.passed)
        self.assertIn("max_rss_growth_mb", (neg_rss.error or "").lower())

    def test_gate_f_zero_write_and_zero_read_ops_guards_fire(self) -> None:
        def fail_soak_writes(
            _url: str,
            _method: str,
            _path: str,
            payload: Optional[Any] = None,
            **_kwargs: Any,
        ) -> Tuple[int, Any, str]:
            is_soak = (
                isinstance(payload, list)
                and bool(payload)
                and isinstance(payload[0], dict)
                and str(payload[0].get("name", "")).startswith("soak_step_")
            )
            if is_soak:
                return 503, {"error": "unavailable"}, "unavailable"
            return 200, {"ok": True}, '{"ok":true}'

        no_writes_res = self._run_mocked_gate_f(http_json_side_effect=fail_soak_writes)
        self.assertFalse(no_writes_res.passed)
        self.assertEqual(no_writes_res.metrics["http_write_ops"], 0)
        self.assertIn("0 write operations", (no_writes_res.error or "").lower())

        def fail_soak_reads(_url: str, sql: str, **_kwargs: Any) -> Dict[str, Any]:
            if threading.current_thread().name.startswith("reader_"):
                raise RuntimeError("simulated read failure")
            return _default_sql_response(sql)

        no_reads_res = self._run_mocked_gate_f(sql_query_side_effect=fail_soak_reads)
        self.assertFalse(no_reads_res.passed)
        self.assertEqual(
            no_reads_res.metrics["sql_read_ops"] + no_reads_res.metrics["search_text_ops"],
            0,
        )
        self.assertIn("0 read operations", (no_reads_res.error or "").lower())

    def test_gate_f_positive_control_passes_with_rss_and_clean_exit(self) -> None:
        samples = iter([120.0, 122.0, 123.0, 124.0, 125.0, 126.0])

        def sample_rss(_pid: int) -> float:
            return next(samples, 126.0)

        res = self._run_mocked_gate_f(
            sample_rss_side_effect=sample_rss,
            soak_secs=0.3,
            rss_sample_interval_secs=0.05,
        )
        self.assertTrue(res.passed, f"Expected Gate F positive control to pass, got error={res.error!r}")
        self.assertGreaterEqual(res.metrics["rss_sample_count"], 3)
        self.assertGreaterEqual(res.metrics["rss_post_warmup_sample_count"], 2)
        self.assertEqual(res.metrics["hung_worker_count"], 0)
        self.assertEqual(res.metrics["hung_workers"], [])
        self.assertGreaterEqual(res.metrics["http_write_ops"], 1)
        self.assertGreaterEqual(res.metrics["sql_read_ops"] + res.metrics["search_text_ops"], 1)
        self.assertIsNotNone(res.metrics["rss_steady_state_growth_mb"])

    def test_gate_f_rss_growth_above_limit_still_fails(self) -> None:
        rss_calls = [0]

        def growing_rss(_pid: int) -> float:
            val = 100.0 + 600.0 * rss_calls[0]
            rss_calls[0] += 1
            return val

        res = self._run_mocked_gate_f(
            sample_rss_side_effect=growing_rss,
            soak_secs=0.3,
            rss_sample_interval_secs=0.05,
            max_rss_growth_mb=512.0,
        )
        self.assertFalse(res.passed)
        self.assertIn("rss stability bound exceeded", (res.error or "").lower())

    def test_gate_f_fails_when_search_text_finds_nothing(self) -> None:
        def never(sql: str, _count: int, **_kw: Any) -> Optional[int]:
            return 0 if "SEARCH_TEXT" in sql else None

        def only_during_the_soak(sql: str, _count: int, **_kw: Any) -> Optional[int]:
            reading = threading.current_thread().name.startswith("reader_")
            return 0 if reading and "SEARCH_TEXT" in sql else None

        for label, override in (("after the warmup", never), ("during the soak", only_during_the_soak)):
            with self.subTest(label):
                res = self._run_mocked_gate_f(count_override=override)
                self.assertFalse(res.passed)
                self.assertRegex(res.error or "", r"SEARCH_TEXT soak_needle_\w+.* found 0 rows")

    def test_gate_f_fails_when_the_other_reader_queries_find_nothing(self) -> None:
        for source in ("FROM soak_events", "WHERE model ="):
            with self.subTest(source=source):
                res = self._run_mocked_gate_f(count_override=lambda sql, _n, source=source, **_kw: 0 if source in sql else None)
                self.assertFalse(res.passed)
                self.assertIn("found 0 rows, expected at least 1", res.error or "")

    def test_gate_f_fails_when_acknowledged_spans_are_missing(self) -> None:
        for label, cluster in (("embedded", {}), ("cluster", {"cluster_url": "http://c:4318", "skip_rss_check": True})):
            with self.subTest(label), mock.patch.object(harness, "GATE_F_CLUSTER_VISIBILITY_SECS", 0.3):
                lost: List[int] = []

                def lose_one(batch: List[Dict[str, Any]], lost: List[int] = lost) -> bool:
                    if lost or not batch[0]["name"].startswith("soak_step_"):
                        return False
                    lost.append(len(batch))
                    return True

                res = self._run_mocked_gate_f(lose_batch=lose_one, **cluster)
                self.assertEqual(lost, [5])
                self.assertFalse(res.passed, "acknowledged spans were lost")
                written, counted = res.metrics["spans_written"], res.metrics["spans_counted"]
                self.assertEqual(written - counted, 5)
                self.assertEqual(res.metrics["search_text_hits"], counted)
                self.assertIn(f"spans_counted={counted}, expected at least {written}", res.error or "")

        with self.subTest("a number above the acknowledged one is no loss"):
            res = self._run_mocked_gate_f(count_override=lambda _sql, count, **_kw: count + 5)
            self.assertTrue(res.passed, res.error)
        with self.subTest("a failed final read is an error, and the metrics are still there"):
            def refuse_final(_url: str, sql: str, **_kw: Any) -> Dict[str, Any]:
                if "name LIKE" in sql:
                    raise RuntimeError("read refused")
                return _default_sql_response(sql)

            res = self._run_mocked_gate_f(sql_query_side_effect=refuse_final)
            self.assertFalse(res.passed)
            self.assertIn("post-soak count: read refused", res.error or "")
            self.assertGreater(res.metrics["spans_written"], 200)

    def test_gate_f_cluster_mode_waits_for_readers_that_lag(self) -> None:
        cluster = {"cluster_url": "http://c:4318", "skip_rss_check": True}
        primary = harness.GATE_F_PRIMARY_READ_HEADERS
        self.assertEqual(primary, {"X-TrajectDB-Read-Preference": "primary"})
        early = [0]

        def lagging(_sql: str, _count: int, extra_headers: Any = None, **_kw: Any) -> Optional[int]:
            early[0] += 1
            if early[0] <= 2:
                return 0  # The first reads after the warmup see nothing yet.
            reading = threading.current_thread().name.startswith("reader_")
            return 0 if reading and extra_headers != primary else None

        res = self._run_mocked_gate_f(count_override=lagging, **cluster)
        self.assertTrue(res.passed, res.error)
        self.assertGreater(res.metrics["search_text_ops"], 0)
        with self.subTest("the embedded server gets no such time"):
            early[0] = 0
            self.assertFalse(self._run_mocked_gate_f(count_override=lagging).passed)

    def test_gate_f_cluster_mode_measures_each_health_url(self) -> None:
        def run(second: Callable[[int], str]) -> Any:
            calls = [0]

            def http(url: str, _method: str, path: str, *_args: Any, **_kw: Any) -> Tuple[int, Any, str]:
                if path != "/metrics":
                    return 200, {"ok": True}, '{"ok":true}'
                body = f"process_resident_memory_bytes {128 * 2**20}\n"
                if "s1" in url:
                    body = second(calls[0])
                    calls[0] += 1
                return 200, body, body

            return self._run_mocked_gate_f(
                http_json_side_effect=http, cluster_url="http://c:4318", cluster_health_url="http://s0:8081, http://s1:8081,"
            )

        growing = run(lambda n: f"process_resident_memory_bytes {(100 + 600 * n) * 2**20}\n")
        self.assertFalse(growing.passed)
        self.assertIn("RSS stability bound exceeded by --cluster-health-url (http://s1:8081)", growing.error or "")
        self.assertNotIn("(http://s0:8081)", growing.error or "")
        self.assertGreaterEqual(growing.metrics["rss_steady_state_growth_mb"], 600)

        no_gauge = run(lambda _n: "trajectdb_component_ready 1\n")
        self.assertFalse(no_gauge.passed)
        self.assertRegex(no_gauge.error or "", r"\(http://s1:8081\): server exports no RSS gauge")
        self.assertEqual(no_gauge.metrics["rss_sample_count"], 0)

        once = run(lambda n: f"process_resident_memory_bytes {2**27}\n" if n == 0 else "")
        self.assertFalse(once.passed)
        self.assertRegex(once.error or "", r"post-warmup RSS samples from --cluster-health-url \(http://s1:8081\)")

        flat = run(lambda _n: f"process_resident_memory_bytes {2**27}\n")
        self.assertTrue(flat.passed, flat.error)
        self.assertEqual(list(flat.metrics["rss_targets"]), ["http://s0:8081", "http://s1:8081"])

    def test_gate_f_cluster_mode_skip_rss_check(self) -> None:
        polled: List[str] = []

        def http(_url: str, _method: str, path: str, *_args: Any, **_kw: Any) -> Tuple[int, Any, str]:
            polled.append(path)
            return 200, {"ok": True}, '{"ok":true}'

        cluster = {"cluster_url": "http://c:4318", "http_json_side_effect": http}
        res = self._run_mocked_gate_f(skip_rss_check=True, **cluster)
        self.assertTrue(res.passed, res.error)
        self.assertEqual(res.metrics["rss_source"], "skipped")
        self.assertEqual(res.metrics["rss_sample_count"], 0)
        self.assertIsNone(res.metrics["rss_steady_state_growth_mb"])
        self.assertIn("(RSS not measured)", res.title)
        self.assertIn("RSS not measured (--skip-rss-check)", res.details)
        self.assertNotIn("/metrics", polled)
        for urls in (None, "", " , "):
            with self.subTest(urls=urls):
                res = self._run_mocked_gate_f(cluster_health_url=urls, **cluster)
                self.assertFalse(res.passed)
                self.assertIn("refusing to pass unmeasured", res.error or "")
                self.assertNotIn("not measured", res.title)
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(harness.main(["--skip-rss-check"]), 2)
        self.assertIn("--skip-rss-check requires --cluster-url", err.getvalue())


class TestExplicitPathsFailClosed(unittest.TestCase):
    def setUp(self) -> None:
        self.sandbox = harness.SandboxManager()
        self.addCleanup(self.sandbox.cleanup)

    def test_empty_bin_value_is_refused(self) -> None:
        fake_bin = _make_fake_binary(self.sandbox.root_dir)
        with mock.patch.object(harness.shutil, "which", return_value=str(fake_bin)):
            for empty in ("", "  "):
                with self.subTest(value=empty), self.assertRaisesRegex(FileNotFoundError, "--bin is empty"):
                    harness.resolve_binary(empty)
            self.assertTrue(harness.os.access(harness.resolve_binary(None), harness.os.X_OK))

    def test_empty_migrations_dir_value_is_refused(self) -> None:
        with mock.patch.dict(harness.os.environ):
            harness.os.environ.pop(harness.DEFAULT_MIGRATIONS_ENV_VAR, None)
            for empty in ("", "  "):
                with self.subTest(value=empty), self.assertRaisesRegex(FileNotFoundError, "--migrations-dir is empty"):
                    harness.resolve_migrations_dir(self.sandbox, empty)
            found, builtin = harness.resolve_migrations_dir(self.sandbox, None)
            self.assertTrue(found.is_dir())
            self.assertTrue(builtin)


class TestGateBDriver(unittest.TestCase):
    """Runs the driver script of Gate B against a stand-in for the clickhouse_driver package."""

    STUB = """
import os, re

class Client:
    def __init__(self, **_kw):
        self.inserted, self.steps = [], 0

    def disconnect(self):
        pass

    def execute(self, sql, rows=None):
        if rows is not None:
            self.inserted = rows
            return len(rows)
        if "FROM spans_per_session" in sql:
            return [(int(os.environ["ROLLUP"]),)]
        if "FROM trace_sessions" in sql:
            return [(self.inserted[0][2],)]
        if "FROM trajectory_items" in sql:
            return [self.inserted[0][4:6]]
        if "dictGetOrDefault" in sql:
            return [("tcp-trace-dict-verified",)]
        if "FROM spans" in sql:
            return [("tcp_seed_span_1", "tier-standard", 1), ("tcp_seed_span_2", "tier-standard", 1)]
        if "FROM traces" in sql:
            return [("t", 2)]
        if "cloud_region" in sql and sql.startswith("SELECT"):
            return [(1, "us-east"), (2, "eu-central")]
        if "FROM sandbox_tcp_evo" in sql:
            return [(1, "us-east"), (2, "us-east")]
        return [(1,)]
"""

    def test_gate_b_driver_fails_when_the_session_rollup_is_empty(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            script = Path(td) / "driver.py"
            script.write_text(harness.GATE_B_DRIVER_SCRIPT, encoding="utf-8")
            (Path(td) / "clickhouse_driver.py").write_text(self.STUB, encoding="utf-8")

            def run(rollup: int) -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    [sys.executable, str(script), "h", "1", "p", "t", "s", "1"],
                    env={"PYTHONPATH": td, "ROLLUP": str(rollup)}, capture_output=True, text=True, timeout=30,
                )

            filled, empty = run(2), run(0)
        self.assertEqual(filled.returncode, 0, filled.stderr)
        self.assertEqual(json.loads(filled.stdout)["lz4"]["spans_per_session_span_count"], 2)
        self.assertNotEqual(empty.returncode, 0)
        self.assertIn("spans_per_session is empty", empty.stderr)


class TestGateEFailClosed(unittest.TestCase):
    """Runs Gate E against two fake servers whose rows a test can change."""

    def _run(self, change_source: Any = None, change_restored: Any = None, probe_counts: bool = True) -> Any:
        def table(name: str, engine: str, ddl: str) -> Dict[str, Any]:
            return {
                "database": "default", "name": name, "engine": engine, "sorting_key": "id", "partition_key": "",
                "primary_key": "id", "create_table_query": ddl,
            }

        def state() -> Dict[str, List[Dict[str, Any]]]:
            return {
                "definitions": [
                    table("datasets", "NativeLSM", ""),
                    table("spans", "NativeColumnar", "CREATE TABLE spans"),
                    table("spans_per_session", "AggregatingMergeTree", "CREATE TABLE spans_per_session"),
                    table("spans_per_session_mv", "MaterializedView", "CREATE MATERIALIZED VIEW spans_per_session_mv"),
                    table("trajectory_items", "ReplacingMergeTree", "CREATE TABLE trajectory_items (role String DEFAULT 'a')"),
                ],
                "migrations": [{"version": 1, "name": "one", "checksum": "c"}],
                "spans": [{"span_id": str(i), "output_text": f"text {i}"} for i in range(10)],
                "scores": [{"name": "accuracy", "value": 0.97}],
                "trace_sessions": [{"trace_session_id": "s"}],
                "traces": [{"id": "t"}],
                "spans_per_session": [{"trace_session_id": "s", "cnt": 10, "tokens": 1650}],
                "backup_evo_tbl": [{"id": 1, "label": "one", "dc_region": "us-west"}],
            }

        source, restored = state(), state()
        if change_source:
            change_source(source)
        if change_restored:
            change_restored(restored)
        labels = {sql: label for label, sql in harness.GATE_E_STATE_QUERIES}
        servers: Dict[str, Dict[str, List[Dict[str, Any]]]] = {}

        def sql_query(url: str, sql: str, **_kw: Any) -> Dict[str, Any]:
            rows: List[Any] = [["backup-verified-trace"]]
            if sql in labels:
                rows = servers[url][labels[sql]]
            elif "FROM spans_per_session" in sql:
                rows = [[sum(r["cnt"] for r in servers[url]["spans_per_session"])]]
            elif "release_channel FROM spans" in sql:
                rows = [["s", "canary-e" if "backup_span_0" in sql else "stable"]]
            return {"columns": [], "rows": json.loads(json.dumps(rows))}

        def http_json(url: str, _method: str, path: str, payload: Any = None, **_kw: Any) -> Tuple[int, Any, str]:
            if path == "/api/v1/spans/batch" and len(payload) == 1 and probe_counts:
                servers[url]["spans_per_session"][0]["cnt"] += 1
            return 200, {}, "{}"

        sandbox = harness.SandboxManager()

        def run_cli(_bin: Path, args: List[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            out = ""
            if args[0] == "backup":
                target = sandbox.root_dir / "gate_e_src_data" / "backups" / args[-1]
                target.mkdir(parents=True)
                (target / "BACKUP_MANIFEST.json").write_text("{}", encoding="utf-8")
                out = f"backup written on the server at '{target}'\n"
            return subprocess.CompletedProcess(args, 0, out, "")

        def wait_for_health(url: str, **_kw: Any) -> None:
            servers[url] = restored if servers else source

        try:
            migrations = sandbox.subdir("migrations")
            (migrations / "001_one.sql").write_text("SELECT 1;", encoding="utf-8")
            with _no_os_signals(sandbox), mock.patch.object(
                sandbox, "spawn", return_value=(_FakeProc(), sandbox.root_dir / "e.log")
            ), mock.patch.multiple(
                harness, sql_query=sql_query, http_json=http_json, run_cli=run_cli, wait_for_health=wait_for_health
            ):
                return harness.run_gate_e(sandbox, sandbox.root_dir / "bin", migrations)
        finally:
            sandbox.cleanup()

    def test_gate_e_fails_when_a_restored_definition_or_span_text_differs(self) -> None:
        with self.subTest("equal servers pass"):
            res = self._run()
            self.assertTrue(res.passed, res.error)
            self.assertTrue(res.metrics["mv_restored"])
            self.assertEqual((res.metrics["definitions_equal"], res.metrics["spans_equal"]), (5, 10))
            self.assertNotIn("100%", " ".join(res.details))

        def no_items(state: Any) -> None:
            state["definitions"].pop()

        def other_default(state: Any) -> None:
            state["definitions"][-1]["create_table_query"] = "CREATE TABLE trajectory_items (role String DEFAULT 'b')"

        def other_database(state: Any) -> None:
            state["definitions"][-1]["database"] = "elsewhere"

        def other_text(state: Any) -> None:
            state["spans"][3]["output_text"] = "damaged"

        for change, named in (
            (no_items, "missing ['default.trajectory_items']"),
            (other_default, "changed ['default.trajectory_items']"),
            (other_database, "extra ['elsewhere.trajectory_items']"),
            (other_text, "Restored spans differ from the source (10 rows, expected 10): {'span_id': '3'"),
            (lambda state: state["traces"].clear(), "Restored traces differ from the source (0 rows, expected 1)"),
        ):
            with self.subTest(named):
                res = self._run(change_restored=change)
                self.assertFalse(res.passed)
                self.assertIn(named, res.error or "")
        with self.subTest("a restored view that no longer counts"):
            res = self._run(probe_counts=False)
            self.assertFalse(res.passed)
            self.assertIn("did not increment", res.error or "")

    def test_gate_e_needs_a_filled_rollup_before_the_backup(self) -> None:
        def zero(state: Any) -> None:
            state["spans_per_session"][0]["cnt"] = 0

        res = self._run(change_source=zero, change_restored=zero)
        self.assertFalse(res.passed)
        self.assertIn("spans_per_session", res.error or "")

    def test_gate_e_never_compares_empty_lists_or_unknown_definitions(self) -> None:
        for label, _sql in harness.GATE_E_STATE_QUERIES:
            with self.subTest(empty=label):
                res = self._run(change_source=lambda s: s[label].clear(), change_restored=lambda s: s[label].clear())
                self.assertFalse(res.passed)
                self.assertIn(f"no rows in {label}", res.error or "")
        for name in ("spans", "spans_per_session_mv", "trajectory_items"):
            def no_ddl(state: Any) -> None:
                next(d for d in state["definitions"] if d["name"] == name)["create_table_query"] = ""

            with self.subTest(without_ddl=name):
                res = self._run(change_source=no_ddl, change_restored=no_ddl)
                self.assertFalse(res.passed)
                self.assertIn(f"no create_table_query for {name}", res.error or "")


if __name__ == "__main__":
    unittest.main()
