#!/usr/bin/env python3
"""Whole numbers from a values file reach the server as plain decimal digits.

Helm decodes the numbers of a values file (and of --set-json) as float64, and `quote` prints a
float64 from 1000000 up in exponent form. --set decodes them as int64, which always prints digits,
so these tests pass every value through a file.
"""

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

ENGINE_ENV = {
    "workers": "TRAJECTDB_WORKERS",
    "pgMaxConns": "TRAJECTDB_PG_MAX_CONNS",
    "drainSecs": "TRAJECTDB_DRAIN_SECS",
    "blockCacheMb": "TRAJECTDB_BLOCK_CACHE_MB",
    "maxQueryMs": "TRAJECTDB_MAX_QUERY_MS",
    "maxQueryMemoryMb": "TRAJECTDB_MAX_QUERY_MEMORY_MB",
    "rateLimitRps": "TRAJECTDB_RATE_LIMIT_RPS",
    "scrubIntervalSecs": "TRAJECTDB_SCRUB_INTERVAL_SECS",
    "compactIntervalSecs": "TRAJECTDB_COMPACT_INTERVAL_SECS",
    "gcGraceSecs": "TRAJECTDB_GC_GRACE_SECS",
    "keepManifests": "TRAJECTDB_KEEP_MANIFESTS",
}
EXPONENT = re.compile(r"\d[eE]\+\d")


@unittest.skipUnless(shutil.which("helm"), "helm CLI not installed")
class TestIntegerValues(unittest.TestCase):
    def _run(self, values, chart=CHART_DIR, *extra):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "values.yaml"
            path.write_text(yaml.safe_dump(values), encoding="utf-8")
            return subprocess.run(
                ["helm", "template", "tdb", str(chart), "-f", str(path), *extra],
                capture_output=True,
                text=True,
                cwd=str(REPO_ROOT),
            )

    def _docs(self, values, chart=CHART_DIR, *extra):
        res = self._run(values, chart, *extra)
        self.assertEqual(res.returncode, 0, res.stderr)
        return res.stdout, [d for d in yaml.safe_load_all(res.stdout) if isinstance(d, dict)]

    def _config(self, docs):
        return next(d for d in docs if d["kind"] == "ConfigMap")["data"]

    def _container(self, docs, kind, name):
        doc = next(d for d in docs if d["kind"] == kind and d["metadata"]["name"] == name)
        return doc["spec"]["template"]["spec"]["containers"][0]

    def _arg(self, container, flag):
        return container["args"][container["args"].index(flag) + 1]

    def test_every_engine_integer_renders_as_digits_from_a_values_file(self):
        for value in (0, 1, 999999, 1000000, 1200000, 2592000, 123456789012):
            with self.subTest(value=value):
                rendered, docs = self._docs({"engine": {key: value for key in ENGINE_ENV}})
                config = self._config(docs)
                for key, env in ENGINE_ENV.items():
                    self.assertEqual(config[env], str(value), f"engine.{key}")
                self.assertIsNone(EXPONENT.search(rendered))

    def test_defaults_render_the_same_text_as_before(self):
        defaults = yaml.safe_load((CHART_DIR / "values.yaml").read_text(encoding="utf-8"))["engine"]
        _, docs = self._docs({})
        config = self._config(docs)
        for key, env in ENGINE_ENV.items():
            self.assertEqual(config[env], str(defaults[key]), f"engine.{key}")

    def test_command_line_integers_render_as_digits_from_a_values_file(self):
        big = 1200000
        mirror = {
            "flushIntervalMs": "--flush-interval-ms",
            "flushMaxRows": "--flush-max-rows",
            "maxTxBufferMb": "--max-tx-buffer-mb",
            "maxTxBufferOps": "--max-tx-buffer-ops",
            "maxTxSpillMb": "--max-tx-spill-mb",
            "txSpillThresholdMb": "--tx-spill-threshold-mb",
            "maxSlotLagMb": "--max-slot-lag-mb",
            "statusIntervalSecs": "--status-interval-secs",
        }
        rendered, docs = self._docs(
            {
                "engine": {"drainSecs": big, "walFsyncEvery": big},
                "statelessS3": {"enabled": True, "snapshotEvery": big},
                "readers": {
                    "enabled": True,
                    "syncIntervalSecs": big,
                    "nvmeCache": {"maxBytesMb": big},
                },
                "backupVerify": {
                    "enabled": True,
                    "sharedBackupClaimName": "scratch",
                    "timeoutSecs": big,
                },
                "pgMirror": {
                    "enabled": True,
                    "credentialsSecret": "mirror",
                    "spill": {"sizeLimitMb": big * 2},
                    **{key: big for key in mirror},
                },
            }
        )
        self.assertIsNone(EXPONENT.search(rendered))

        shard = self._container(docs, "StatefulSet", "tdb-shard")
        env = {e["name"]: e.get("value") for e in shard["env"]}
        self.assertEqual(env["TRAJECTDB_WAL_FSYNC_EVERY"], str(big))
        self.assertEqual(env["TRAJECTDB_STATELESS_SNAPSHOT_EVERY"], str(big))
        self.assertEqual(self._arg(shard, "--stateless-s3-snapshot-every"), str(big))

        reader = self._container(docs, "StatefulSet", "tdb-readers")
        for flag in ("--sync-interval-secs", "--nvme-cache-max-mb", "--drain-secs"):
            self.assertEqual(self._arg(reader, flag), str(big), flag)
        self.assertEqual(self._arg(self._container(docs, "Deployment", "tdb-coordinator"), "--drain-secs"), str(big))

        pg = self._container(docs, "Deployment", "tdb-pg-mirror")
        for key, flag in mirror.items():
            self.assertEqual(self._arg(pg, flag), str(big), f"pgMirror.{key}")

        for value, expected in ((None, "32"), (0, "0"), ("64", "64")):
            with self.subTest(txSpillThresholdMb=value):
                pg_values = {"enabled": True, "credentialsSecret": "mirror", "txSpillThresholdMb": value}
                _, other = self._docs({"pgMirror": pg_values})
                spill = self._arg(self._container(other, "Deployment", "tdb-pg-mirror"), "--tx-spill-threshold-mb")
                self.assertEqual(spill, expected)

        drill = next(d for d in docs if d["kind"] == "CronJob" and d["metadata"]["name"] == "tdb-backup-verify")
        env = drill["spec"]["jobTemplate"]["spec"]["template"]["spec"]["containers"][0]["env"]
        self.assertIn({"name": "BACKUP_TIMEOUT_SECS", "value": str(big)}, env)

    def test_text_and_unset_values(self):
        # Quoted numbers stay as written, and an unset value reaches the server as an empty string.
        cases = (("2592000", "2592000"), (" 7200 ", "7200"), ("+3600", "+3600"), ("", ""), (None, ""))
        for value, expected in cases:
            with self.subTest(value=value):
                _, docs = self._docs({"engine": {"gcGraceSecs": value}})
                self.assertEqual(self._config(docs)["TRAJECTDB_GC_GRACE_SECS"], expected)

    def test_values_that_are_not_whole_numbers_fail_the_render_and_name_the_key(self):
        for value in (-1, 0.5, "30d", "2.592e+06", "1_000", True, [1], {"a": 1}):
            with self.subTest(value=value):
                res = self._run({"engine": {"gcGraceSecs": value}})
                self.assertNotEqual(res.returncode, 0)
                self.assertIn("engine.gcGraceSecs must be a non-negative whole number", res.stderr)

    def test_values_saved_by_earlier_releases_still_render(self):
        # `helm upgrade --reuse-values` renders this chart with the value set of the older chart.
        for fixture in ("v1.12.0-values.yaml", "pre-per-pod-certs-values.yaml"):
            with self.subTest(fixture=fixture), tempfile.TemporaryDirectory() as td:
                chart = Path(td) / "trajectdb"
                shutil.copytree(CHART_DIR, chart)
                shutil.copyfile(FIXTURES / fixture, chart / "values.yaml")
                saved = yaml.safe_load((FIXTURES / fixture).read_text(encoding="utf-8"))["engine"]
                _, docs = self._docs({}, chart, "--is-upgrade")
                config = self._config(docs)
                for key, env in ENGINE_ENV.items():
                    if key in saved:
                        self.assertEqual(config[env], str(saved[key]), f"engine.{key}")


if __name__ == "__main__":
    unittest.main()
