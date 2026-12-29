#!/usr/bin/env python3
"""The shard disk cache is opt-in, reaches the server and stays off the data volume."""

import unittest

from chart_render import (
    HAVE_HELM, RAW_DIR, SHARD, chart_with_saved_values, container, flag_values, load_yaml, mebibytes, one,
    pod_spec, render, run_template, sets,
)

ON = "shards.nvmeCache.enabled=true"


@unittest.skipUnless(HAVE_HELM, "helm CLI not installed")
class TestShardNvmeCacheRender(unittest.TestCase):
    def _shard(self, *args, **kwargs):
        return one(render(*args, **kwargs), "StatefulSet", SHARD)

    def _cache_claim(self, *args):
        volumes = {v["name"]: v for v in pod_spec(self._shard(*args))["volumes"]}
        return volumes["nvme-cache"]["ephemeral"]["volumeClaimTemplate"]["spec"]

    def test_shard_cache_is_opt_in_and_outside_the_data_volume(self):
        with chart_with_saved_values() as old_chart:
            for label, shard in (
                ("defaults", self._shard()),
                ("saved values", self._shard("--is-upgrade", chart=old_chart)),
            ):
                with self.subTest(label):
                    self.assertNotIn("nvme-cache", str(shard))
            with self.subTest("saved values, then enabled"):
                shard = self._shard("--is-upgrade", *sets(ON), chart=old_chart)
                self.assertEqual(flag_values(container(shard, "trajectdb")["args"], "--nvme-cache-mb"), ["40960"])

        shard = self._shard(*sets(ON, "shards.rolesCheck.enabled=true"))
        server = container(shard, "trajectdb")
        (cache_dir,) = flag_values(server["args"], "--nvme-cache-dir")
        mounts = {m["mountPath"]: m["name"] for m in server["volumeMounts"]}
        self.assertIn(cache_dir, mounts)
        self.assertNotEqual(mounts[cache_dir], mounts["/data"])
        self.assertFalse(cache_dir.startswith("/data"))
        self.assertFalse(server["volumeMounts"][list(mounts).index(cache_dir)].get("readOnly", False))
        # The claim must not outlive the pod, and the live StatefulSet must accept it.
        self.assertIn("ephemeral", next(v for v in pod_spec(shard)["volumes"] if v["name"] == mounts[cache_dir]))
        self.assertEqual([t["metadata"]["name"] for t in shard["spec"]["volumeClaimTemplates"]], ["data"])
        (capacity,) = flag_values(server["args"], "--nvme-cache-mb")
        self.assertRegex(capacity, r"^[0-9]+$")
        size = self._cache_claim(*sets(ON))["resources"]["requests"]["storage"]
        self.assertLess(int(capacity), mebibytes(size))
        # Only the server uses the cache, and the shutdown hook stays a plain command.
        roles_check = container(shard, "roles-check", init=True)
        self.assertNotIn(cache_dir, [m["mountPath"] for m in roles_check["volumeMounts"]])
        self.assertEqual(set(server["lifecycle"]["preStop"]), {"exec"})

    def test_an_empty_storage_class_leaves_the_choice_to_the_cluster(self):
        own, shard = "shards.nvmeCache.storageClass=", "shards.storageClassName="
        self.assertEqual(self._cache_claim(*sets(ON, own + "ssd", shard + "disk"))["storageClassName"], "ssd")
        self.assertEqual(self._cache_claim(*sets(ON, own, shard + "disk"))["storageClassName"], "disk")
        # An empty string would switch dynamic provisioning off and leave the pod Pending.
        self.assertNotIn("storageClassName", self._cache_claim(*sets(ON, own, shard)))

    def test_capacity_must_fit_the_volume(self):
        size, capacity = "shards.nvmeCache.size=", "shards.nvmeCache.maxBytesMb="
        for good in ((size + "50Gi", capacity + "51199"), (size + "2Ti", capacity + "2000000"), (size + "50G", capacity + "47000")):
            with self.subTest(good=good):
                args = container(self._shard(*sets(ON, *good)), "trajectdb")["args"]
                self.assertEqual(flag_values(args, "--nvme-cache-mb"), [good[1].split("=")[1]])
        for bad in (
            (size + "50Gi", capacity + "51200"),
            (size + "50G", capacity + "48000"),
            (size + "10Gi",),
            (size + "50GB",),
            (size + "large",),
            (capacity + "0",),
            (capacity + "-1",),
            (capacity + "40Gi",),
        ):
            with self.subTest(bad=bad):
                res = run_template(*sets(ON, *bad))
                self.assertNotEqual(res.returncode, 0)
                self.assertIn("shards.nvmeCache.", res.stderr)


class TestRawManifestCacheClaim(unittest.TestCase):
    def test_raw_manifest_does_not_claim_a_cache_it_does_not_set(self):
        path = RAW_DIR / "shards-statefulset.yaml"
        args = container(one(load_yaml(path), "StatefulSet", "trajectdb-shard"), "trajectdb")["args"]
        dirs = flag_values(args, "--nvme-cache-dir")
        for cache_dir in dirs:
            self.assertFalse(cache_dir.startswith("/data"))
        if not dirs:
            comments = " ".join(
                line.split("#", 1)[1].strip() for line in path.read_text(encoding="utf-8").splitlines() if "#" in line
            )
            self.assertNotRegex(comments, r"(?i)nvme[^.]*\bserves\b[^.]*\bcache\b")
            self.assertIn("cached in RAM only", comments)


if __name__ == "__main__":
    unittest.main()
