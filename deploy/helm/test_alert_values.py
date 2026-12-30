#!/usr/bin/env python3
"""The number that a ratio or endpoint alert prints is the one its text talks about.

PromQL's `and` returns the samples of its left side, so the order of a guard decides what $value is.
"""

import operator
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

from chart_render import HAVE_HELM, REPO_ROOT, render, select, sets

SKEW, CACHE, EJECTED = "TrajectDbShardSkewHigh", "TrajectDbColumnCacheHitRatioLow", "TrajectDbShardEndpointsEjected"
AGGREGATES = {"max": max, "sum": sum, "avg": lambda v: sum(v) / len(v)}
SPANS, DISK = "trajectdb_spans_total", "trajectdb_columnar_disk_bytes"
HITS, MISSES = "trajectdb_column_cache_hits_total", "trajectdb_column_cache_misses_total"
EJECTED_GAUGE = "trajectdb_coordinator_ejected_endpoints"
GB = 10**9
LEVELS = (("or",), ("and",), ("<", ">"), ("+",), ("/",))


def evaluate(expr, samples):
    """Value of a one-series expression, None for an empty result."""
    call = re.compile(r"(max|sum|avg)(?: by \(pod\))? \(?(?:rate\()?(\w+)\{[^}]*\}(?:\[5m\]\)\))?\)?")
    expr = re.sub(r"\b(max|sum|avg)\(", r"\1 (", expr)
    expr = call.sub(lambda m: repr(float(AGGREGATES[m.group(1)](samples[m.group(2)]))), expr)
    tokens = re.findall(r"[0-9.]+(?:e[+-]?\d+)?|[()<>+/]|and|or|\S+", expr)

    def parse(level):
        if level == len(LEVELS):
            token = tokens.pop(0)
            if token != "(":
                return float(token)
            value = parse(0)
            assert tokens.pop(0) == ")"
            return value
        left = parse(level + 1)
        while tokens and tokens[0] in LEVELS[level]:
            op, right = tokens.pop(0), parse(level + 1)
            if op == "or":
                left = right if left is None else left
            elif left is None or right is None:
                left = None
            elif op in "<>":
                left = left if {"<": operator.lt, ">": operator.gt}[op](left, right) else None
            elif op == "/":
                left = left / right if right else float("nan")
            elif op == "+":
                left = left + right
        return left

    value = parse(0)
    assert not tokens, tokens
    return value


def rule_spec():
    (doc,) = select(render(*sets("monitoring.prometheusRule.enabled=true")), "PrometheusRule")
    return doc["spec"]


@unittest.skipUnless(HAVE_HELM, "helm CLI not installed")
class TestAlertValues(unittest.TestCase):
    def setUp(self):
        self.rules = {r["alert"]: r for g in rule_spec()["groups"] for r in g["rules"]}

    def _value(self, alert, **samples):
        return evaluate(self.rules[alert]["expr"], samples)

    def test_ratio_alerts_print_the_ratio(self):
        even = [GB, GB, GB]
        self.assertAlmostEqual(self._value(SKEW, **{SPANS: [500_000, 500_000, 2_000_000], DISK: even}), 2.0)
        self.assertAlmostEqual(self._value(SKEW, **{SPANS: [5, 5, 5], DISK: [GB, GB, 6 * GB]}), 2.25)
        # When both branches match, the span ratio is shown.
        self.assertAlmostEqual(self._value(SKEW, **{SPANS: [1, 1, 4], DISK: [GB, GB, 6 * GB]}), 2.0)
        self.assertAlmostEqual(self._value(CACHE, **{HITS: [250], MISSES: [250]}), 0.5)
        # The conditions are the same as before: balanced, empty or idle clusters do not fire.
        self.assertIsNone(self._value(SKEW, **{SPANS: [5, 5, 5], DISK: even}))
        self.assertIsNone(self._value(SKEW, **{SPANS: [0, 0, 0], DISK: [0, 0, 0]}))
        self.assertIsNone(self._value(CACHE, **{HITS: [900], MISSES: [100]}))
        self.assertIsNone(self._value(CACHE, **{HITS: [0], MISSES: [0]}))

    def test_one_dead_endpoint_seen_by_two_coordinators_counts_once(self):
        self.assertEqual(self._value(EJECTED, **{EJECTED_GAUGE: [1, 1]}), 1)
        self.assertEqual(self._value(EJECTED, **{EJECTED_GAUGE: [1, 3]}), 3)
        self.assertIsNone(self._value(EJECTED, **{EJECTED_GAUGE: [0, 0]}))
        table = (REPO_ROOT / "docs" / "operations" / "monitoring-and-alerts.md").read_text(encoding="utf-8")
        (row,) = re.findall(rf"(?m)^\| `{EJECTED}` \|.*$", table)
        self.assertIn(f"`max({EJECTED_GAUGE}) > 0`", row)


@unittest.skipUnless(HAVE_HELM and shutil.which("promtool"), "helm or promtool not installed")
class TestAlertText(unittest.TestCase):
    def test_promtool_descriptions(self):
        spec = rule_spec()

        def series(metric, pod, values):
            return {"series": f'{metric}{{namespace="ns",pod="{pod}"}}', "values": values}

        cases = {
            SKEW: (
                [series(SPANS, f"tdb-shard-{i}", f"{n}x40") for i, n in enumerate((500_000, 500_000, 2_000_000))],
                {}, "skew ratio is 2.00x",
            ),
            CACHE: (
                [series(m, "tdb-shard-0", "0+15000x40") for m in (HITS, MISSES)],
                {"pod": "tdb-shard-0"}, "Cache hit ratio is 50%",
            ),
            EJECTED: (
                [series(EJECTED_GAUGE, f"tdb-coordinator-{i}", "1x40") for i in range(2)], {}, "ejected 1 unhealthy",
            ),
        }
        with tempfile.TemporaryDirectory() as td:
            rules = Path(td) / "rules.yaml"
            rules.write_text(yaml.safe_dump(spec), encoding="utf-8")
            for alert, (inputs, labels, text) in cases.items():
                with self.subTest(alert=alert):
                    # promtool prints the annotations it got when the expected ones differ.
                    test = {
                        "rule_files": [str(rules)],
                        "tests": [{
                            "interval": "1m",
                            "input_series": inputs,
                            "alert_rule_test": [{"eval_time": "30m", "alertname": alert, "exp_alerts": [
                                {"exp_labels": labels, "exp_annotations": {"summary": "show the real text"}}
                            ]}],
                        }],
                    }
                    path = Path(td) / "test.yaml"
                    path.write_text(yaml.safe_dump(test), encoding="utf-8")
                    res = subprocess.run(["promtool", "test", "rules", str(path)], capture_output=True, text=True)
                    got = (res.stdout + res.stderr).split("got:", 1)[1]
                    self.assertIn(text, got)


if __name__ == "__main__":
    unittest.main()
