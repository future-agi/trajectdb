#!/usr/bin/env python3
"""objectStore.uri names a bucket: a path in it fails the render instead of being dropped."""

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
CHART_DIR = REPO_ROOT / "deploy" / "helm" / "trajectdb"
FIXTURES = REPO_ROOT / "deploy" / "helm" / "fixtures"
# The default render before the check existed: every object prefix starts at prefixRoot.
SHARD_PREFIXES = "cluster-v3/tdb-shard-0,cluster-v3/tdb-shard-1,cluster-v3/tdb-shard-2"


@unittest.skipUnless(shutil.which("helm"), "helm CLI not installed")
class TestObjectStoreUri(unittest.TestCase):
    def _run(self, *args, chart=CHART_DIR):
        return subprocess.run(
            ["helm", "template", "tdb", str(chart), *args],
            capture_output=True,
            text=True,
            cwd=str(REPO_ROOT),
        )

    def _config(self, *args, chart=CHART_DIR):
        res = self._run(*args, chart=chart)
        self.assertEqual(res.returncode, 0, res.stderr)
        docs = [d for d in yaml.safe_load_all(res.stdout) if isinstance(d, dict)]
        return next(d for d in docs if d["kind"] == "ConfigMap")["data"]

    def test_a_path_fails_and_the_message_says_what_to_set(self):
        for uri, bucket, path in (
            ("s3://acme-data/staging", "s3://acme-data", "staging"),
            ("s3://acme-data/team/prod/", "s3://acme-data", "team/prod"),
            ("s3://acme-data//prod", "s3://acme-data", "prod"),
            ("gs://acme-data/prod", "gs://acme-data", "prod"),
            (" s3://acme-data/prod ", "s3://acme-data", "prod"),
        ):
            for mode in ((), ("--is-upgrade",)):
                with self.subTest(uri=uri, mode=mode):
                    res = self._run("--set-string", f"objectStore.uri={uri}", *mode)
                    self.assertNotEqual(res.returncode, 0)
                    err = res.stderr
                    self.assertIn("objectStore.uri must name only the bucket", err)
                    self.assertIn(f"Set objectStore.uri={bucket}.", err)
                    self.assertIn(f"{path}/cluster-v3", err)
                    self.assertIn("keep objectStore.prefixRoot=cluster-v3", err)
                    self.assertIn("cluster-v3/tdb-shard-<ordinal>", err)

    def test_bucket_only_uris_and_other_schemes_render_with_unchanged_prefixes(self):
        for uri in (
            "s3://acme-data",
            "s3://acme-data/",
            "gs://acme-data",
            "gs://acme-data/",
            "s3://<your-bucket>",
            # The path of a file URI is the store itself.
            "file:///var/lib/objects/prod",
            "",
        ):
            with self.subTest(uri=uri):
                config = self._config("--set-string", f"objectStore.uri={uri}")
                self.assertEqual(config["TRAJECTDB_OBJECT_STORE"], uri)
                self.assertEqual(config["TRAJECTDB_OBJECT_STORE_PREFIXES"], SHARD_PREFIXES)

    def test_prefix_root_separates_two_releases_in_one_bucket(self):
        prefixes = [
            self._config("--set", "objectStore.uri=s3://acme-data", "--set", f"objectStore.prefixRoot={root}")[
                "TRAJECTDB_OBJECT_STORE_PREFIXES"
            ]
            for root in ("staging/cluster-v3", "prod/cluster-v3")
        ]
        self.assertTrue(prefixes[0].startswith("staging/cluster-v3/tdb-shard-0,"))
        self.assertTrue(prefixes[1].startswith("prod/cluster-v3/tdb-shard-0,"))
        self.assertFalse(set(prefixes[0].split(",")) & set(prefixes[1].split(",")))

    def test_shipped_overlays_and_saved_values_render(self):
        for overlay in sorted((CHART_DIR / "values").glob("*.yaml")):
            with self.subTest(overlay=overlay.name):
                self._config("-f", str(overlay))
        for fixture in ("v1.12.0-values.yaml", "pre-per-pod-certs-values.yaml"):
            with self.subTest(fixture=fixture), tempfile.TemporaryDirectory() as td:
                chart = Path(td) / "trajectdb"
                shutil.copytree(CHART_DIR, chart)
                shutil.copyfile(FIXTURES / fixture, chart / "values.yaml")
                self._config("--is-upgrade", chart=chart)


if __name__ == "__main__":
    unittest.main()
