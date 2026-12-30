#!/usr/bin/env python3
"""No threshold rule of the raw manifests fires on a healthy cluster without repeated prompts."""

import operator
import re
import unittest

from chart_render import RAW_DIR, load_yaml, select

COMPARE = {"<": operator.lt, ">": operator.gt, "<=": operator.le, ">=": operator.ge, "==": operator.eq, "!=": operator.ne}
HEALTHY = {
    "up": 1,
    "trajectdb_component_ready": 1,
    "trajectdb_coordinator_ejected_endpoints": 0,
    "trajectdb_scrub_corrupted_objects": 0,
}


class TestRawManifestAlerts(unittest.TestCase):
    def test_no_threshold_rule_fires_on_a_healthy_empty_cluster(self):
        (rules,) = select(load_yaml(RAW_DIR / "servicemonitor.yaml"), "PrometheusRule")
        rules = [r for group in rules["spec"]["groups"] for r in group["rules"]]
        self.assertGreater(len(rules), 4)
        # An empty shard reports a deduplication ratio of 1.0, unique prompts a little more.
        for ratio in (1.0, 1.2):
            samples = {**HEALTHY, "trajectdb_merkle_dedup_ratio": ratio}
            evaluated = 0
            for rule in rules:
                simple = re.fullmatch(r"(\w+)(?:\{[^}]*\})?\s*(<=|>=|==|!=|<|>)\s*([0-9.]+)", rule["expr"].strip())
                if not simple:
                    continue
                metric, compare, limit = simple.groups()
                with self.subTest(alert=rule["alert"], ratio=ratio):
                    self.assertIn(metric, samples, "give this metric its healthy value")
                    self.assertFalse(COMPARE[compare](samples[metric], float(limit)))
                evaluated += 1
            self.assertGreaterEqual(evaluated, 4)


if __name__ == "__main__":
    unittest.main()
