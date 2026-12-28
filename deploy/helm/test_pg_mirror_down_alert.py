#!/usr/bin/env python3
"""The chart alerts when the PostgreSQL mirror process is gone, not only when it reports a fault.

The behaviour tests evaluate the rendered rules with `promtool test rules` and are skipped where
promtool is not installed. The render tests need only helm.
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
DOWN = "TrajectDbPgMirrorDown"
MIRROR = ("--set", "pgMirror.enabled=true", "--set", "pgMirror.credentialsSecret=mirror")
READY = 'trajectdb_pg_mirror_ready{namespace="ns",pod="%s-pg-mirror-5d9c-x",slot="s"}'


def render_rules(*args):
    res = subprocess.run(
        [
            "helm", "template", "tdb", str(CHART_DIR), "-n", "ns",
            "--set", "monitoring.prometheusRule.enabled=true", *args,
        ],
        capture_output=True,
        text=True,
        cwd=str(REPO_ROOT),
    )
    assert res.returncode == 0, res.stderr
    rule = next(
        d for d in yaml.safe_load_all(res.stdout) if isinstance(d, dict) and d["kind"] == "PrometheusRule"
    )
    return rule["spec"]


@unittest.skipUnless(shutil.which("helm"), "helm CLI not installed")
class TestPgMirrorDownAlertRender(unittest.TestCase):
    def _alerts(self, *args):
        return {r["alert"]: r for g in render_rules(*args)["groups"] for r in g["rules"]}

    def test_rule_is_rendered_only_with_the_mirror(self):
        self.assertNotIn(DOWN, self._alerts())
        alerts = self._alerts(*MIRROR)
        rule = alerts[DOWN]
        # The whole rule, so that a change is noticed where promtool is not installed.
        self.assertEqual(
            " ".join(rule["expr"].split()),
            'avg_over_time(((count(trajectdb_pg_mirror_ready{namespace="ns",pod=~"tdb-pg-mirror.+"}) > bool 0)'
            " or vector(0))[5m:15s]) < 0.5"
            ' or max(increase(kube_pod_container_status_restarts_total{namespace="ns",pod=~"tdb-pg-mirror.+"}[1h])) > 2.5',
        )
        self.assertEqual(rule["for"], "5m")
        # Alertmanager tells alerts apart by their labels, so the alerts of two releases must differ in them.
        self.assertEqual(
            rule["labels"],
            {"severity": "critical", "component": "pg-mirror", "namespace": "ns", "deployment": "tdb-pg-mirror"},
        )
        # The other rules stay as they are.
        without = self._alerts()
        self.assertEqual({k: v for k, v in alerts.items() if k != DOWN}, without)

    def test_runbook_and_alert_table_cover_the_rule(self):
        slug = self._alerts(*MIRROR)[DOWN]["annotations"]["runbook_url"].rstrip("/").rsplit("/", 1)[1]
        runbook = REPO_ROOT / "docs" / "operations" / "alerts" / f"{slug}.md"
        self.assertIn(DOWN, runbook.read_text(encoding="utf-8"))
        table = (REPO_ROOT / "docs" / "operations" / "monitoring-and-alerts.md").read_text(encoding="utf-8")
        self.assertRegex(table, rf"(?m)^\| `{DOWN}` \| `critical` \|")


@unittest.skipUnless(shutil.which("helm") and shutil.which("promtool"), "helm or promtool not installed")
class TestPgMirrorDownAlertBehaviour(unittest.TestCase):
    """One sample is one 15s scrape. `stale` is what Prometheus records for a failed scrape."""

    def _check(self, series, expected):
        """expected: {minutes: True if the alert must fire}"""
        with tempfile.TemporaryDirectory() as td:
            rules = Path(td) / "rules.yaml"
            rules.write_text(yaml.safe_dump(render_rules(*MIRROR)), encoding="utf-8")
            rule = next(
                r for g in yaml.safe_load(rules.read_text())["groups"] for r in g["rules"] if r["alert"] == DOWN
            )
            fired = [{"exp_labels": rule["labels"], "exp_annotations": rule["annotations"]}]
            test = {
                "rule_files": [str(rules)],
                "evaluation_interval": "15s",
                "tests": [
                    {
                        "interval": "15s",
                        "input_series": [{"series": name, "values": values} for name, values in series.items()],
                        "alert_rule_test": [
                            {"eval_time": f"{minutes}m", "alertname": DOWN, "exp_alerts": fired if fires else []}
                            for minutes, fires in expected.items()
                        ]
                        # The two rules that need a live sample stay silent in every case here.
                        + [
                            {"eval_time": f"{minutes}m", "alertname": other, "exp_alerts": []}
                            for minutes in expected
                            for other in ("TrajectDbPgMirrorNotReady", "TrajectDbPgMirrorWalLagHigh")
                        ],
                    }
                ],
            }
            path = Path(td) / "test.yaml"
            path.write_text(yaml.safe_dump(test), encoding="utf-8")
            res = subprocess.run(["promtool", "test", "rules", str(path)], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_running_mirror_never_fires(self):
        self._check({READY % "tdb": "1x240"}, {5: False, 30: False, 60: False})

    def test_initial_snapshot_never_fires(self):
        snapshot = 'trajectdb_pg_mirror_snapshot_complete{namespace="ns",pod="tdb-pg-mirror-5d9c-x",slot="s"}'
        self._check({READY % "tdb": "0x240", snapshot: "0x240"}, {5: False, 30: False, 60: False})

    def test_process_that_exits_for_good_fires_and_stays(self):
        self._check({READY % "tdb": "1x40 stale"}, {10: False, 12: False, 18: True, 60: True})

    def test_restart_loop_with_a_scraped_sample_every_five_minutes_fires_and_stays(self):
        # 40 good scrapes, then one scrape per five-minute restart back-off.
        loop = "1x40 " + " ".join(["stale _x18 1"] * 10)
        self._check({READY % "tdb": loop}, {10: False, 20: True, 25: True, 40: True, 55: True})

    def test_restart_loop_with_minutes_between_two_exits_fires(self):
        # The process reports for 14 of every 15 minutes, so only the restart count shows the loop.
        ready = " ".join(["1x55 stale _x2"] * 8)
        restarts = 'kube_pod_container_status_restarts_total{namespace="ns",pod="tdb-pg-mirror-5d9c-x",container="pg-mirror"}'
        counts = " ".join(f"{n}x59" for n in range(8))
        self._check({READY % "tdb": ready, restarts: counts}, {10: False, 25: False, 70: True, 110: True})
        # Two restarts within the hour, for example after node problems, are not a loop. `increase` reports a
        # little more than two for them when the samples do not cover the hour completely.
        self._check(
            {READY % "tdb": "1x480", restarts: "_x3 5x20 6x20 7x400"}, {12: False, 30: False, 52: False, 59: False, 70: False}
        )

    def test_mirror_that_was_never_scraped_fires(self):
        self._check({READY % "other": "1x240"}, {4: False, 6: True, 60: True})

    def test_restart_for_an_upgrade_does_not_fire(self):
        # Two minutes without a sample, then a replacement pod reports.
        old, new = READY % "tdb", (READY % "tdb").replace("5d9c-x", "7f21-y")
        self._check({old: "1x40 stale", new: "_x48 1x192"}, {10: False, 12: False, 15: False, 20: False, 60: False})

    def test_new_install_does_not_fire_while_the_pod_starts(self):
        self._check({READY % "tdb": "_x7 1x232"}, {2: False, 5: False, 8: False, 60: False})


if __name__ == "__main__":
    unittest.main()
