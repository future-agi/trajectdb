#!/usr/bin/env python3
"""Coordinator memory settings: optional flags and a memory limit that fits the worker count."""

import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
CHART_DIR = REPO_ROOT / "deploy" / "helm" / "trajectdb"
FIXTURES = REPO_ROOT / "deploy" / "helm" / "fixtures"
SANDBOX_VALUES = REPO_ROOT / "deploy" / "k8s-sandbox" / "trajectdb-values-sandbox.yaml"
HTTP_RS = REPO_ROOT / "src" / "server" / "http.rs"
FLAGS = {"maxFaninMb": "--max-fanin-mb", "memoryLimitMb": "--coordinator-memory-limit-mb"}


def coordinator_container(docs):
    deployment = next(
        d for d in docs if isinstance(d, dict) and d["kind"] == "Deployment" and d["metadata"]["name"].endswith("-coordinator")
    )
    return deployment["spec"]["template"]["spec"]["containers"][0]


@unittest.skipUnless(shutil.which("helm"), "helm CLI not installed")
class TestCoordinatorMemoryFlags(unittest.TestCase):
    def _run(self, coordinator=None, chart=CHART_DIR, *args):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "values.yaml"
            path.write_text(yaml.safe_dump({"coordinator": coordinator or {}}), encoding="utf-8")
            return subprocess.run(
                ["helm", "template", "tdb", str(chart), "-f", str(path), *args],
                capture_output=True,
                text=True,
                cwd=str(REPO_ROOT),
            )

    def _args(self, coordinator=None, chart=CHART_DIR, *args):
        res = self._run(coordinator, chart, *args)
        self.assertEqual(res.returncode, 0, res.stderr)
        return coordinator_container(yaml.safe_load_all(res.stdout))["args"]

    def test_unset_values_render_no_flag(self):
        for values in ({}, dict.fromkeys(FLAGS), dict.fromkeys(FLAGS, "")):
            with self.subTest(values=values):
                self.assertFalse(set(self._args(values)) & set(FLAGS.values()))

    def test_set_values_render_digits(self):
        # The server ignores a --max-fanin-mb that is not plain digits.
        for value in (1, 32, 2000000):
            with self.subTest(value=value):
                args = self._args(dict.fromkeys(FLAGS, value))
                for flag in FLAGS.values():
                    self.assertEqual(args[args.index(flag) + 1], str(value))

    def test_zero_and_text_fail_and_name_the_key(self):
        for key in FLAGS:
            for value in (0, "64Mi", -1):
                with self.subTest(key=key, value=value):
                    res = self._run({key: value})
                    self.assertNotEqual(res.returncode, 0)
                    self.assertIn(f"coordinator.{key} must be", res.stderr)

    def test_values_saved_by_earlier_releases_render_no_flag(self):
        for fixture in ("v1.12.0-values.yaml", "pre-per-pod-certs-values.yaml"):
            with self.subTest(fixture=fixture), tempfile.TemporaryDirectory() as td:
                chart = Path(td) / "trajectdb"
                shutil.copytree(CHART_DIR, chart)
                shutil.copyfile(FIXTURES / fixture, chart / "values.yaml")
                args = self._args({}, chart, "--is-upgrade")
                self.assertFalse(set(args) & set(FLAGS.values()))


@unittest.skipUnless(shutil.which("helm"), "helm CLI not installed")
class TestCoordinatorMemorySizing(unittest.TestCase):
    """limits.memory covers the largest request body of every worker and one query budget."""

    UNITS = {"Mi": 1, "Gi": 1024}

    def _mib(self, quantity):
        self.assertRegex(quantity, r"^[0-9]+(Mi|Gi)$")
        return int(quantity[:-2]) * self.UNITS[quantity[-2:]]

    def _check(self, container):
        body = re.search(r"const MAX_BODY_BYTES: usize = (\d+) \* 1024 \* 1024;", HTTP_RS.read_text(encoding="utf-8"))
        self.assertIsNotNone(body, "MAX_BODY_BYTES not found in src/server/http.rs")
        args = container["args"]
        workers = int(args[args.index("--workers") + 1])
        flag = FLAGS["memoryLimitMb"]
        budget = int(args[args.index(flag) + 1]) if flag in args else 256
        limit = self._mib(container["resources"]["limits"]["memory"])
        self.assertGreaterEqual(limit, workers * int(body.group(1)) + budget)
        # The request did not grow, so nodes that fit the earlier release still fit this one.
        self.assertLessEqual(self._mib(container["resources"]["requests"]["memory"]), 2048)

    def test_chart_defaults_and_every_shipped_overlay(self):
        overlays = [None, *sorted((CHART_DIR / "values").glob("*.yaml")), SANDBOX_VALUES]
        for overlay in overlays:
            with self.subTest(overlay=overlay.name if overlay else "defaults"):
                args = ["-f", str(overlay)] if overlay else []
                res = subprocess.run(
                    ["helm", "template", "tdb", str(CHART_DIR), *args], capture_output=True, text=True
                )
                self.assertEqual(res.returncode, 0, res.stderr)
                self._check(coordinator_container(yaml.safe_load_all(res.stdout)))

    def test_raw_manifest(self):
        manifest = REPO_ROOT / "deploy" / "kubernetes" / "coordinator-deployment.yaml"
        self._check(coordinator_container(yaml.safe_load_all(manifest.read_text(encoding="utf-8"))))


if __name__ == "__main__":
    unittest.main()
