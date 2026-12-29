#!/usr/bin/env python3
"""shards.preserveDowngrade reaches every container that opens /data, and a typo never passes."""

import unittest

from chart_render import (
    HAVE_HELM, SHARD, chart_with_saved_values, env_values, one, pod_spec, render, run_template, sets,
)

NAME = "TRAJECTDB_RAFT_PRESERVE_DOWNGRADE"
KEY = "shards.preserveDowngrade"


@unittest.skipUnless(HAVE_HELM, "helm CLI not installed")
class TestPreserveDowngrade(unittest.TestCase):
    def _env(self, *args, **kwargs):
        """{container: values of the variable} for every container that mounts /data."""
        spec = pod_spec(one(render(*args, **kwargs), "StatefulSet", SHARD))
        return {
            c["name"]: env_values(c, NAME)
            for c in spec.get("initContainers", []) + spec["containers"]
            if "/data" in [m["mountPath"] for m in c["volumeMounts"]]
        }

    def test_value_sets_the_variable_on_shard_pods(self):
        shapes = {
            "standalone": [],
            "multi-raft": sets("multiRaft.enabled=true"),
            "stateless": sets("statelessS3.enabled=true"),
        }
        for label, shape in shapes.items():
            for args in (["--set", f"{KEY}=true"], ["--set-string", f"{KEY}=true"], ["--set", f"{KEY}=1"],
                         ["--set-string", f"{KEY}=TRUE"]):
                with self.subTest(shape=label, args=args):
                    self.assertEqual(self._env(*shape, *args), {"trajectdb": ["1"]})
        with self.subTest("roles check"):
            env = self._env(*sets(f"{KEY}=true", "shards.rolesCheck.enabled=true"))
            self.assertEqual(env, {"roles-check": ["1"], "trajectdb": ["1"]})

    def test_default_and_saved_values_render_no_variable_and_bad_values_fail(self):
        roles_check = sets("shards.rolesCheck.enabled=true")
        self.assertEqual(self._env(*roles_check), {"roles-check": [], "trajectdb": []})
        with chart_with_saved_values() as old_chart:
            self.assertEqual(self._env("--is-upgrade", chart=old_chart), {"trajectdb": []})
        for off in ("false", "False", "0", ""):
            for option in ("--set", "--set-string"):
                with self.subTest(off=off, option=option):
                    env = self._env(*roles_check, option, f"{KEY}={off}")
                    self.assertEqual(env, {"roles-check": [], "trajectdb": []})
        for bad in ("yes", "no", "flase", "on", "2", "{true}"):
            with self.subTest(bad=bad):
                res = run_template("--set", f"{KEY}={bad}")
                self.assertNotEqual(res.returncode, 0)
                self.assertIn(f"{KEY} must be true or false", res.stderr)


if __name__ == "__main__":
    unittest.main()
