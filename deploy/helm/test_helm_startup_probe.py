#!/usr/bin/env python3
"""TRA-344: shard and reader containers carry a values-driven startupProbe on the probe port, so a
long WAL replay or S3 segment mount is not cut short by the steady-state liveness probe."""

import re
import shutil
import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
CHART_DIR = REPO_ROOT / "deploy" / "helm" / "trajectdb"
VALUES_FILE = CHART_DIR / "values.yaml"
RAW_SHARDS = REPO_ROOT / "deploy" / "kubernetes" / "shards-statefulset.yaml"


def probe_body(doc: str, probe: str) -> str:
    """Return the indented lines under the first `<probe>:` key in one manifest document."""
    match = re.search(rf"(?m)^( +){probe}:\n((?:\1 +\S.*\n)+)", doc)
    if match is None:
        raise AssertionError(f"no {probe} in manifest:\n{doc}")
    return match.group(2)


class StartupProbeAsserts:
    """Shared checks for a container's startupProbe and its unchanged livenessProbe."""

    def assert_startup_probe(self, doc: str, period: int, threshold: int) -> None:
        body = probe_body(doc, "startupProbe")
        self.assertRegex(body, r"(?m)^ +httpGet:$")
        self.assertRegex(body, r"(?m)^ +path: /healthz$")
        self.assertRegex(body, r"(?m)^ +port: 8081$")
        self.assertRegex(body, rf"(?m)^ +periodSeconds: {period}$")
        self.assertRegex(body, rf"(?m)^ +failureThreshold: {threshold}$")

    def assert_steady_state_liveness(self, doc: str) -> None:
        body = probe_body(doc, "livenessProbe")
        self.assertRegex(body, r"(?m)^ +path: /healthz$")
        self.assertRegex(body, r"(?m)^ +port: 8081$")
        self.assertRegex(body, r"(?m)^ +initialDelaySeconds: 5$")
        self.assertRegex(body, r"(?m)^ +periodSeconds: 10$")
        self.assertNotIn("failureThreshold", body)


class TestStartupProbeStatic(unittest.TestCase, StartupProbeAsserts):
    """Checks that run without the helm CLI."""

    def test_raw_shard_statefulset_has_startup_probe(self):
        text = RAW_SHARDS.read_text(encoding="utf-8")
        docs = [
            d for d in re.split(r"(?m)^---$", text)
            if re.search(r"(?m)^kind: StatefulSet$", d)
        ]
        self.assertEqual(len(docs), 1, "expected exactly one StatefulSet in shards-statefulset.yaml")
        self.assert_startup_probe(docs[0], period=5, threshold=60)
        self.assert_steady_state_liveness(docs[0])

    def test_values_expose_startup_probe_for_shards_and_readers(self):
        values_text = VALUES_FILE.read_text(encoding="utf-8")
        for section in ("shards", "readers"):
            with self.subTest(section=section):
                block = re.search(rf"(?m)^{section}:\n((?:[ \t]+.*\n|[ \t]*\n)*)", values_text)
                self.assertIsNotNone(block, f"no top-level {section}: block in values.yaml")
                self.assertRegex(
                    block.group(1),
                    r"(?m)^  startupProbe:\n    periodSeconds: 5\n    failureThreshold: 60$",
                )


@unittest.skipUnless(shutil.which("helm"), "helm CLI not installed")
class TestStartupProbeRender(unittest.TestCase, StartupProbeAsserts):
    """`helm template` renders the startupProbe from values for shards and readers."""

    def _render(self, *extra_args: str) -> str:
        cmd = ["helm", "template", "trajectdb", str(CHART_DIR), *extra_args]
        res = subprocess.run(cmd, capture_output=True, text=True, cwd=str(REPO_ROOT))
        self.assertEqual(res.returncode, 0, res.stderr)
        return res.stdout

    def _workload(self, rendered: str, kind: str, name: str) -> str:
        docs = [
            d for d in re.split(r"(?m)^---$", rendered)
            if re.search(rf"(?m)^kind: {kind}$", d) and re.search(rf"(?m)^  name: {name}$", d)
        ]
        self.assertEqual(len(docs), 1, f"expected exactly one {kind} named {name}")
        return docs[0]

    def test_default_render_shard_statefulset_has_startup_probe(self):
        shard = self._workload(self._render(), "StatefulSet", "trajectdb-shard")
        self.assert_startup_probe(shard, period=5, threshold=60)
        self.assert_steady_state_liveness(shard)

    def test_readers_enabled_render_reader_deployment_has_startup_probe(self):
        rendered = self._render("--set", "readers.enabled=true")
        reader = self._workload(rendered, "Deployment", "trajectdb-readers")
        self.assert_startup_probe(reader, period=5, threshold=60)
        self.assert_steady_state_liveness(reader)
        shard = self._workload(rendered, "StatefulSet", "trajectdb-shard")
        self.assert_startup_probe(shard, period=5, threshold=60)

    def test_startup_probe_follows_values(self):
        rendered = self._render(
            "--set", "readers.enabled=true",
            "--set", "shards.startupProbe.periodSeconds=7",
            "--set", "shards.startupProbe.failureThreshold=240",
            "--set", "readers.startupProbe.periodSeconds=9",
            "--set", "readers.startupProbe.failureThreshold=120",
        )
        shard = self._workload(rendered, "StatefulSet", "trajectdb-shard")
        reader = self._workload(rendered, "Deployment", "trajectdb-readers")
        self.assert_startup_probe(shard, period=7, threshold=240)
        self.assert_startup_probe(reader, period=9, threshold=120)
        self.assert_steady_state_liveness(shard)
        self.assert_steady_state_liveness(reader)


if __name__ == "__main__":
    unittest.main()
