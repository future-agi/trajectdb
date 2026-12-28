#!/usr/bin/env python3
"""Unit tests for fail-closed validation in deploy/sandbox/run_full_sandbox_validation.py."""

from __future__ import annotations

import contextlib
import importlib.util
import json
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple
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
    ) -> Any:
        sandbox = harness.SandboxManager()
        try:
            fake_bin = sandbox.root_dir / "fake_bin"
            fake_bin.write_text("", encoding="utf-8")
            fake_proc = _FakeProc(pid=_FAKE_SENTINEL_PID)
            http_fn = http_json_side_effect or (lambda *_a, **_kw: (200, {"ok": True}, '{"ok":true}'))
            sql_fn = sql_query_side_effect or (lambda _url, sql, **_kw: _default_sql_response(sql))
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
                harness, "http_json", side_effect=http_fn
            ), mock.patch.object(
                harness, "sql_query", side_effect=sql_fn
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


if __name__ == "__main__":
    unittest.main()
