#!/usr/bin/env python3
"""Without Raft, a state-dir claim means exactly one coordinator in every rendered place."""

import shutil
import tempfile
import unittest
from pathlib import Path

from chart_render import (
    CHART_DIR, COORDINATOR, HAVE_HELM, container, flag_values, one, render, run_template, select, sets,
)

PDB = "tdb-coordinator-pdb"
CLAIM = sets("raft.enabled=false", "coordinator.stateDir.existingClaim=coord-state")
OLD_PDB = sets("podDisruptionBudget.enabled=true")
NOTES_AS_CONFIG_MAP = """apiVersion: v1
kind: ConfigMap
metadata:
  name: notes
data:
  text: {{ tpl (.Files.Get "notes.txt") . | quote }}
"""


@unittest.skipUnless(HAVE_HELM, "helm CLI not installed")
class TestCoordinatorStateDir(unittest.TestCase):
    def _shape(self, *args):
        docs = render(*args)
        deployment = one(docs, "Deployment", COORDINATOR)
        (peers,) = flag_values(container(deployment, "coordinator")["args"], "--coordinator-replicas")
        scalers = [
            h for h in select(docs, "HorizontalPodAutoscaler") if h["spec"]["scaleTargetRef"]["name"] == COORDINATOR
        ]
        return deployment["spec"]["replicas"], peers, len(scalers)

    def _budget(self, *args):
        spec = dict(one(render(*args), "PodDisruptionBudget", PDB)["spec"])
        del spec["selector"]
        return spec

    def test_state_dir_claim_without_raft_renders_exactly_one_coordinator(self):
        for extra in ("coordinator.replicas=1", "coordinator.replicas=2", "coordinator.hpa.maxReplicas=50",
                      "coordinator.hpa.enabled=false", "coordinator.replicas=null"):
            with self.subTest(extra=extra):
                self.assertEqual(self._shape(*CLAIM, *sets(extra)), (1, "1", 0))
        # An explicit 0 stops the coordinator for recovery work and must survive an upgrade.
        for option in ("--set", "--set-string"):
            with self.subTest(stopped=option):
                self.assertEqual(self._shape(*CLAIM, option, "coordinator.replicas=0"), (0, "1", 0))

    def test_the_budget_never_blocks_a_drain_of_the_single_coordinator(self):
        for label, budget in (("pdb.yaml", []), ("older budget", OLD_PDB)):
            with self.subTest(label):
                self.assertEqual(self._budget(*CLAIM, *budget), {"maxUnavailable": 1})
                explicit = self._budget(*CLAIM, *budget, *sets("pdb.coordinator.minAvailable=1"))
                self.assertEqual(explicit, {"minAvailable": 1})
                # 0 is a value, not an unset field.
                explicit = self._budget(*CLAIM, *budget, *sets("pdb.coordinator.maxUnavailable=0"))
                self.assertEqual(explicit, {"maxUnavailable": 0})
                both = run_template(
                    *CLAIM, *budget, *sets("pdb.coordinator.minAvailable=1", "pdb.coordinator.maxUnavailable=1")
                )
                self.assertNotEqual(both.returncode, 0)
                self.assertIn("pdb.coordinator cannot set both", both.stderr)

    def test_other_shapes_keep_replicas_and_autoscaler(self):
        shapes = {
            "defaults": [],
            "claim with raft": sets("coordinator.stateDir.existingClaim=coord-state"),
            "no claim": sets("raft.enabled=false"),
        }
        for label, args in shapes.items():
            with self.subTest(label):
                self.assertEqual(self._shape(*args), (2, "20", 1))
                self.assertEqual(self._budget(*args), {"minAvailable": 1})
                self.assertEqual(self._budget(*args, *OLD_PDB), {"minAvailable": 1})
        with self.subTest("the install notes say what the claim overrides"):
            # `helm template` leaves NOTES.txt out, so a chart copy renders the same text into a ConfigMap.
            with tempfile.TemporaryDirectory() as td:
                chart = Path(td) / "trajectdb"
                shutil.copytree(CHART_DIR, chart)
                shutil.copyfile(chart / "templates" / "NOTES.txt", chart / "notes.txt")
                (chart / "templates" / "notes.yaml").write_text(NOTES_AS_CONFIG_MAP, encoding="utf-8")
                for args, told in ((CLAIM, True), ([], False)):
                    notes = one(render(*args, chart=chart), "ConfigMap", "notes")["data"]["text"]
                    self.assertIn("kubectl", notes)
                    self.assertEqual("coordinator.stateDir.existingClaim" in notes, told)


if __name__ == "__main__":
    unittest.main()
