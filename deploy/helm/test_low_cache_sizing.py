#!/usr/bin/env python3
"""The block cache and the scan memory fit the memory limit in every shape the repository ships."""

import unittest

from chart_render import (
    CHART_DIR, HAVE_HELM, RAW_DIR, SANDBOX_DIR, SHARD, load_yaml, mebibytes, one, pod_spec, render, select,
)


class CacheSizing(unittest.TestCase):
    def check(self, config, workload):
        cache = int(config["data"]["TRAJECTDB_BLOCK_CACHE_MB"])
        query = int(config["data"]["TRAJECTDB_MAX_QUERY_MEMORY_MB"])
        limit = mebibytes(pod_spec(workload)["containers"][0]["resources"]["limits"]["memory"])
        self.assertLessEqual(cache, 0.35 * limit)
        # An object store adds a second cache of the same size. Scans reserve at least 512 MiB.
        self.assertLessEqual(2 * cache + max(512, 2 * query), limit)


@unittest.skipUnless(HAVE_HELM, "helm CLI not installed")
class TestChartCacheSizing(CacheSizing):
    def test_shard_caches_fit_the_memory_limit_of_every_shipped_shape(self):
        overlays = sorted((CHART_DIR / "values").glob("*.yaml")) + [SANDBOX_DIR / "trajectdb-values-sandbox.yaml"]
        self.assertGreater(len(overlays), 3)
        with_readers = 0
        for overlay in [None, *overlays]:
            docs = render(*(["-f", overlay] if overlay else []))
            config = one(docs, "ConfigMap", "tdb-config")
            for name in (SHARD, "tdb-readers"):
                for workload in select(docs, "StatefulSet", name):
                    with_readers += name == "tdb-readers"
                    with self.subTest(overlay=overlay.name if overlay else "defaults", workload=name):
                        self.check(config, workload)
        self.assertGreater(with_readers, 0)


class TestRawCacheSizing(CacheSizing):
    def test_raw_manifest_cache_fits_the_shard_limit(self):
        config = one(load_yaml(RAW_DIR / "configmap.yaml"), "ConfigMap", "trajectdb-config")
        self.check(config, one(load_yaml(RAW_DIR / "shards-statefulset.yaml"), "StatefulSet", "trajectdb-shard"))


if __name__ == "__main__":
    unittest.main()
