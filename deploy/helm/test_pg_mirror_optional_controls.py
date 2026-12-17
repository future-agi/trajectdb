#!/usr/bin/env python3
"""TRA-30: the pg-mirror Deployment omits unset heartbeat and hard-abort controls and passes an
explicit zero.

pg-mirror reads TRAJECTDB_PG_HEARTBEAT_INTERVAL_SECS and TRAJECTDB_PG_MAX_SLOT_LAG_HARD_ABORT_MB
only when the flag is absent, and treats 0 as off. A null value must leave the argument out, and an
explicit 0 must reach the command line so it can override an environment variable.

The CLI parses both flags as unsigned integers. Helm decodes numbers in a values file as float64,
which `quote` prints in exponent form from 1e6 up, so the chart must render decimal strings.
An empty string and false also omit the argument. Negative, fractional and non-numeric values
must fail the render instead of reaching the CLI.
"""

import json
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
CHART_DIR = REPO_ROOT / "deploy" / "helm" / "trajectdb"
VALUES_FILE = CHART_DIR / "values.yaml"
BASE = ("--set", "pgMirror.enabled=true", "--set", "pgMirror.credentialsSecret=mirror")
OPTIONS = {
    "heartbeatIntervalSecs": "--heartbeat-interval-secs",
    "maxSlotLagHardAbortMb": "--max-slot-lag-hard-abort-mb",
}


class TestPgMirrorOptionalControlsStatic(unittest.TestCase):
    """Checks that run without the helm CLI."""

    def test_values_leave_both_controls_unset(self):
        values = VALUES_FILE.read_text(encoding="utf-8")
        block = re.search(r"(?m)^pgMirror:\n((?:[ \t]+.*\n|[ \t]*\n)*)", values)
        self.assertIsNotNone(block, "no top-level pgMirror: block in values.yaml")
        for name in OPTIONS:
            with self.subTest(option=name):
                self.assertRegex(block.group(1), rf"(?m)^  {name}: null$")


@unittest.skipUnless(shutil.which("helm"), "helm CLI not installed")
class TestPgMirrorOptionalControlsRender(unittest.TestCase):
    """`helm template` passes each control only when it has a value, including zero."""

    def _run(self, *extra_args):
        cmd = ["helm", "template", "trajectdb", str(CHART_DIR), *extra_args]
        return subprocess.run(cmd, capture_output=True, text=True, cwd=str(REPO_ROOT))

    def _render(self, *extra_args):
        res = self._run(*extra_args)
        self.assertEqual(res.returncode, 0, res.stderr)
        return res.stdout

    def _render_error(self, *extra_args):
        res = self._run(*BASE, *extra_args)
        self.assertNotEqual(res.returncode, 0, res.stdout)
        return res.stderr

    def _mirror_deployments(self, rendered):
        return [
            d for d in re.split(r"(?m)^---$", rendered)
            if re.search(r"(?m)^kind: Deployment$", d) and re.search(r"(?m)^  name: trajectdb-pg-mirror$", d)
        ]

    def _args(self, *extra_args):
        docs = self._mirror_deployments(self._render(*BASE, *extra_args))
        self.assertEqual(len(docs), 1, "expected exactly one Deployment named trajectdb-pg-mirror")
        block = re.search(r"(?m)^( +)args:\n((?:\1  - .*\n)+)", docs[0])
        self.assertIsNotNone(block, f"no args list in the pg-mirror Deployment:\n{docs[0]}")
        items = re.findall(r"(?m)^ +- (.*)$", block.group(2))
        # Every argument is rendered through `quote`, which yields a JSON-compatible string here.
        return [json.loads(item) if item.startswith('"') else item for item in items]

    @staticmethod
    def _write_values(path, values):
        # JSON scalars are valid YAML, so null, "" and false keep their types in the file.
        lines = "".join(f"  {name}: {json.dumps(value)}\n" for name, value in values.items())
        path.write_text(f"pgMirror:\n{lines}", encoding="utf-8")

    def assert_controls(self, args, values):
        self.assertEqual(args[0], "pg-mirror")
        self.assertNotIn("--allow-rebootstrap-on-missing-checkpoint", args)
        self.assertNotIn("--rebootstrap", args)
        for name, flag in OPTIONS.items():
            if name in values:
                self.assertEqual(args.count(flag), 1, args)
                self.assertEqual(args[args.index(flag) + 1], str(values[name]), args)
            else:
                self.assertNotIn(flag, args)

    def test_default_install_renders_no_mirror(self):
        self.assertEqual(self._mirror_deployments(self._render()), [])

    def test_set_values_omit_unset_controls_and_pass_explicit_zero(self):
        for values in ({}, {"heartbeatIntervalSecs": 7}, {"maxSlotLagHardAbortMb": 1024},
                       {"heartbeatIntervalSecs": 0, "maxSlotLagHardAbortMb": 0},
                       {"heartbeatIntervalSecs": 12, "maxSlotLagHardAbortMb": 256},
                       {"heartbeatIntervalSecs": 1048576, "maxSlotLagHardAbortMb": 1048576}):
            with self.subTest(values=values):
                flags = [arg for name, value in values.items()
                         for arg in ("--set", f"pgMirror.{name}={value}")]
                self.assert_controls(self._args(*flags), values)

    def test_values_file_passes_explicit_zero(self):
        # Helm decodes numbers in a values file differently from --set integers.
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "values.yaml"
            for values in ({"heartbeatIntervalSecs": 0, "maxSlotLagHardAbortMb": 0},
                           {"heartbeatIntervalSecs": 30, "maxSlotLagHardAbortMb": 2048}):
                with self.subTest(values=values):
                    self._write_values(path, values)
                    self.assert_controls(self._args("-f", str(path)), values)

    def test_values_file_renders_large_numbers_in_decimal(self):
        # A float64 of 1e6 or more would otherwise render as "1.048576e+06", which the CLI rejects.
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "values.yaml"
            for values in ({"maxSlotLagHardAbortMb": 1048576, "heartbeatIntervalSecs": 0},
                           {"heartbeatIntervalSecs": 1048576, "maxSlotLagHardAbortMb": 0},
                           {"heartbeatIntervalSecs": 86400, "maxSlotLagHardAbortMb": 4194304}):
                with self.subTest(values=values):
                    self._write_values(path, values)
                    self.assert_controls(self._args("-f", str(path)), values)

    def test_values_file_null_empty_and_false_omit_controls(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "values.yaml"
            for values in ({"heartbeatIntervalSecs": None, "maxSlotLagHardAbortMb": ""},
                           {"heartbeatIntervalSecs": "", "maxSlotLagHardAbortMb": None},
                           {"heartbeatIntervalSecs": False, "maxSlotLagHardAbortMb": False}):
                with self.subTest(values=values):
                    self._write_values(path, values)
                    self.assert_controls(self._args("-f", str(path)), {})

    def test_set_null_empty_and_false_omit_controls(self):
        for unset in ("null", "", "false"):
            with self.subTest(unset=unset):
                flags = ",".join(f"pgMirror.{name}={unset}" for name in OPTIONS)
                self.assert_controls(self._args("--set", flags), {})

    def test_set_string_zero_passes_zero(self):
        for name in OPTIONS:
            with self.subTest(option=name):
                self.assert_controls(self._args("--set-string", f"pgMirror.{name}=0"), {name: 0})

    def test_set_rejects_non_integer_values(self):
        for name, invalid in (("heartbeatIntervalSecs", "true"), ("maxSlotLagHardAbortMb", "-1"),
                              ("heartbeatIntervalSecs", "2.5"), ("maxSlotLagHardAbortMb", "bad"),
                              ("heartbeatIntervalSecs", "1e6")):
            with self.subTest(option=name, invalid=invalid):
                stderr = self._render_error("--set", f"pgMirror.{name}={invalid}")
                self.assertIn(f"pgMirror.{name} must be a non-negative integer", stderr)

    def test_values_file_rejects_non_integer_values(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "values.yaml"
            for name, invalid in (("heartbeatIntervalSecs", 2.5), ("maxSlotLagHardAbortMb", -1),
                                  ("maxSlotLagHardAbortMb", True), ("heartbeatIntervalSecs", "30s")):
                with self.subTest(option=name, invalid=invalid):
                    self._write_values(path, {name: invalid})
                    stderr = self._render_error("-f", str(path))
                    self.assertIn(f"pgMirror.{name} must be a non-negative integer", stderr)


if __name__ == "__main__":
    unittest.main()
