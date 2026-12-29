#!/usr/bin/env python3
"""A changed setting rolls the workloads that read it, and no others.

Pods read the chart's ConfigMap through envFrom, which Kubernetes resolves only when a container
starts. A workload therefore picks up a new value only when its pod template changes too.
"""

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
CHART_DIR = REPO_ROOT / "deploy" / "helm" / "trajectdb"
FIXTURES = REPO_ROOT / "deploy" / "helm" / "fixtures"

SHARD, READERS, COORDINATOR, COMPACTOR, RAFT, MIRROR = (
    "tdb-shard",
    "tdb-readers",
    "tdb-coordinator",
    "tdb-compactor",
    "tdb-raft",
    "tdb-pg-mirror",
)
BASE = {
    "readers": {"enabled": True},
    "pgMirror": {"enabled": True, "credentialsSecret": "mirror"},
    "objectStore": {"uri": "s3://acme-data"},
}
# Setting -> (new value, the workloads whose process reads it from the ConfigMap or an argument).
SETTINGS = {
    ("engine", "workers"): (24, {SHARD}),
    ("engine", "pgMaxConns"): (512, set()),
    ("engine", "drainSecs"): (20, {SHARD, READERS, COORDINATOR}),
    ("engine", "blockCacheMb"): (1024, {SHARD, READERS}),
    ("engine", "maxQueryMs"): (60000, {SHARD, READERS}),
    ("engine", "maxQueryMemoryMb"): (256, {SHARD, READERS}),
    ("engine", "rateLimitRps"): (50, {SHARD, READERS}),
    ("engine", "piiRedact"): (False, {SHARD}),
    ("engine", "walFsyncEvery"): (8, {SHARD}),
    ("engine", "scrubIntervalSecs"): (7200, {SHARD}),
    ("engine", "compactIntervalSecs"): (60, {COMPACTOR}),
    ("engine", "gcGraceSecs"): (604800, {COMPACTOR}),
    ("engine", "keepManifests"): (64, {COMPACTOR}),
    ("objectStore", "publishIntervalMs"): (5000, {SHARD}),
}


def merge(base, extra):
    out = dict(base)
    for key, value in extra.items():
        out[key] = merge(out.get(key, {}), value) if isinstance(value, dict) else value
    return out


@unittest.skipUnless(shutil.which("helm"), "helm CLI not installed")
class TestConfigRollout(unittest.TestCase):
    def _templates(self, extra=None, chart=CHART_DIR, *args):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "values.yaml"
            path.write_text(yaml.safe_dump(merge(BASE, extra or {})), encoding="utf-8")
            res = subprocess.run(
                ["helm", "template", "tdb", str(chart), "-n", "ns", "-f", str(path), *args],
                capture_output=True,
                text=True,
                cwd=str(REPO_ROOT),
            )
        self.assertEqual(res.returncode, 0, res.stderr)
        return {
            d["metadata"]["name"]: d["spec"]["template"]
            for d in yaml.safe_load_all(res.stdout)
            if isinstance(d, dict) and d["kind"] in ("Deployment", "StatefulSet")
        }

    def _rolled(self, extra, base=None):
        before, after = self._templates(base), self._templates(merge(base or {}, extra))
        self.assertEqual(set(before), set(after))
        return {name for name in before if before[name] != after[name]}

    def test_each_setting_rolls_exactly_the_workloads_that_read_it(self):
        engine = yaml.safe_load((CHART_DIR / "values.yaml").read_text(encoding="utf-8"))["engine"]
        covered = {key for section, key in SETTINGS if section == "engine"}
        self.assertEqual(covered, set(engine), "add new engine.* settings to SETTINGS")
        for (section, key), (value, expected) in SETTINGS.items():
            with self.subTest(setting=f"{section}.{key}"):
                self.assertEqual(self._rolled({section: {key: value}}), expected)

    def test_settings_of_an_optional_feature_roll_only_where_it_is_on(self):
        pgwire, stateless = {"pgwire": {"enabled": True}}, {"statelessS3": {"enabled": True}}
        self.assertEqual(self._rolled({"engine": {"pgMaxConns": 512}}, pgwire), {SHARD, COORDINATOR})
        self.assertEqual(self._rolled({"engine": {"gcGraceSecs": 604800}}, stateless), {SHARD, COMPACTOR})
        self.assertEqual(self._rolled({"objectStore": {"publishIntervalMs": 5000}}, stateless), set())
        # A switch that is quoted in the values file counts, as in the other templates.
        quoted = {"pgwire": {"enabled": "true"}, "statelessS3": {"enabled": "true"}}
        self.assertEqual(self._rolled({"engine": {"pgMaxConns": 512, "gcGraceSecs": 604800}}, quoted), {SHARD, COORDINATOR, COMPACTOR})

    def test_unchanged_settings_roll_nothing(self):
        self.assertEqual(self._rolled({}), set())

    def test_a_new_data_location_restarts_only_the_mirror(self):
        for extra, expected in (
            ({"uri": "s3://other-bucket"}, {MIRROR}),
            ({"endpoint": "https://s3.example.internal"}, set()),
            ({"region": "eu-west-1"}, set()),
        ):
            with self.subTest(extra=extra):
                self.assertEqual(self._rolled({"objectStore": extra}), expected)

    def test_a_new_shard_count(self):
        rolled = self._rolled({"shards": {"replicas": 4}})
        self.assertFalse(rolled & {SHARD, COORDINATOR, RAFT, MIRROR})
        # The compactor has to learn the new prefix, or it never compacts that shard.
        self.assertIn(COMPACTOR, rolled)
        # With Multi-Raft the pod templates of shards and coordinators carry the shard list.
        multi_raft = {"multiRaft": {"enabled": True, "replicasPerShard": 3}}
        rolled = self._rolled({"shards": {"replicas": 6}}, multi_raft)
        self.assertLessEqual({SHARD, COORDINATOR}, rolled)

    def test_enabling_readers_leaves_the_shards_running(self):
        off = self._templates({"readers": {"enabled": False}})
        on = self._templates()
        self.assertEqual(off[SHARD], on[SHARD])

    def test_every_listed_setting_exists_in_the_config_map(self):
        helper = (CHART_DIR / "templates" / "_helpers.tpl").read_text(encoding="utf-8")
        body = helper.split('define "trajectdb.configChecksum"', 1)[1].split("$config :=", 1)[0]
        listed = {word.strip('"') for word in body.replace(")", " ").split() if word.startswith('"TRAJECTDB_')}
        config_map = (CHART_DIR / "templates" / "configmap.yaml").read_text(encoding="utf-8")
        self.assertGreater(len(listed), 10)
        for key in sorted(listed):
            self.assertIn(f"  {key}:", config_map)

    def test_values_saved_by_earlier_releases_still_render(self):
        for fixture in ("v1.12.0-values.yaml", "pre-per-pod-certs-values.yaml"):
            with self.subTest(fixture=fixture), tempfile.TemporaryDirectory() as td:
                chart = Path(td) / "trajectdb"
                shutil.copytree(CHART_DIR, chart)
                shutil.copyfile(FIXTURES / fixture, chart / "values.yaml")
                for template in self._templates({}, chart, "--is-upgrade").values():
                    checksum = template["metadata"].get("annotations", {}).get("checksum/config", "0" * 64)
                    self.assertRegex(checksum, r"^[0-9a-f]{64}$")


if __name__ == "__main__":
    unittest.main()
