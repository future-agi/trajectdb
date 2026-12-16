#!/usr/bin/env python3
"""Helm objectStore.publishIntervalMs renders TRAJECTDB_OBJECT_STORE_PUBLISH_INTERVAL_MS cleanly,
including explicit zero (opt-out) and large integers without scientific notation."""

import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
CHART_DIR = REPO_ROOT / "deploy" / "helm" / "trajectdb"
VALUES_FILE = CHART_DIR / "values.yaml"


class TestObjectStorePublishIntervalStatic(unittest.TestCase):
    """Checks that run without the helm CLI."""

    def test_values_default_publish_interval_ms_is_1000(self):
        values = VALUES_FILE.read_text(encoding="utf-8")
        block = re.search(r"(?m)^objectStore:\n((?:[ \t]+.*\n|[ \t]*\n)*)", values)
        self.assertIsNotNone(block, "no top-level objectStore: block in values.yaml")
        self.assertRegex(block.group(1), r"(?m)^  publishIntervalMs: 1000$")

    def test_configmap_maps_publish_interval_env(self):
        cm = (CHART_DIR / "templates" / "configmap.yaml").read_text(encoding="utf-8")
        self.assertIn("TRAJECTDB_OBJECT_STORE_PUBLISH_INTERVAL_MS", cm)


@unittest.skipUnless(shutil.which("helm"), "helm CLI not installed")
class TestObjectStorePublishIntervalRender(unittest.TestCase):
    """helm template renders default 1000, explicit 0 opt-out, and large decimal strings cleanly."""

    def _run(self, *extra_args):
        cmd = ["helm", "template", "trajectdb", str(CHART_DIR), *extra_args]
        return subprocess.run(cmd, capture_output=True, text=True, cwd=str(REPO_ROOT))

    def _configmap_value(self, rendered: str, key: str) -> str:
        docs = [
            d for d in re.split(r"(?m)^---$", rendered)
            if re.search(r"(?m)^kind: ConfigMap$", d)
        ]
        self.assertEqual(len(docs), 1, "expected exactly one ConfigMap")
        m = re.search(rf'(?m)^  {re.escape(key)}:\s*"([^"]*)"$', docs[0])
        self.assertIsNotNone(m, f"missing ConfigMap key {key} in:\n{docs[0]}")
        return m.group(1)

    def test_default_renders_1000(self):
        res = self._run()
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(
            self._configmap_value(res.stdout, "TRAJECTDB_OBJECT_STORE_PUBLISH_INTERVAL_MS"),
            "1000",
        )

    def test_set_zero_disables_timed_publisher(self):
        res = self._run("--set", "objectStore.publishIntervalMs=0")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(
            self._configmap_value(res.stdout, "TRAJECTDB_OBJECT_STORE_PUBLISH_INTERVAL_MS"),
            "0",
        )

    def test_values_file_zero_and_large_decimal(self):
        for val, expected in [("0", "0"), ("3600000", "3600000")]:
            with tempfile.NamedTemporaryFile("w", suffix=".yaml") as f:
                f.write(f"objectStore:\n  publishIntervalMs: {val}\n")
                f.flush()
                res = self._run("-f", f.name)
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertEqual(
                    self._configmap_value(res.stdout, "TRAJECTDB_OBJECT_STORE_PUBLISH_INTERVAL_MS"),
                    expected,
                )

    def test_rejects_negative_fractional_empty_and_non_numeric(self):
        for bad_arg in [
            ("--set", "objectStore.publishIntervalMs=-1"),
            ("--set", "objectStore.publishIntervalMs=1.5"),
            ("--set-string", "objectStore.publishIntervalMs=25ms"),
            ("--set-string", "objectStore.publishIntervalMs="),
        ]:
            res = self._run(*bad_arg)
            self.assertNotEqual(res.returncode, 0, f"{bad_arg} unexpectedly succeeded")


if __name__ == "__main__":
    unittest.main()
