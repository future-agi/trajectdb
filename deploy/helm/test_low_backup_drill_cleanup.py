#!/usr/bin/env python3
"""The backup drill removes its copy after every outcome and never one that is still in use.

The rendered CronJob script runs here with a stand-in server command and a temporary /scratch.
"""

import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

from chart_render import HAVE_HELM, one, render, sets

DRILL = sets(
    "backupVerify.enabled=true", "backupVerify.sharedBackupClaimName=shared", "backupVerify.verifyAllShards=false"
)
STAND_IN = """#!/bin/sh
case "$1" in
  backup)
    while [ "$#" -gt 0 ]; do [ "$1" = "--out" ] && NAME="$2"; shift; done
    DIR="@SCRATCH@/tdb-shard-0/${NAME}"
    mkdir -p "${DIR}"; touch "${DIR}/BACKUP_MANIFEST.json.tmp"
    if [ "${BACKUP_RC}" = 0 ]; then mv "${DIR}/BACKUP_MANIFEST.json.tmp" "${DIR}/BACKUP_MANIFEST.json"; exit 0; fi
    # The client gives up while the shard goes on: files keep arriving, the directory is made again.
    ( sleep 1; mkdir -p "${DIR}"; touch "${DIR}/late"; mv "${DIR}/BACKUP_MANIFEST.json.tmp" "${DIR}/BACKUP_MANIFEST.json" ) \\
      >/dev/null 2>&1 &
    exit "${BACKUP_RC}" ;;
  verify-backup) exit "${VERIFY_RC}" ;;
esac
exit 64
"""


@unittest.skipUnless(HAVE_HELM, "helm CLI not installed")
class TestBackupDrillCleanup(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.scratch = Path(temp.name) / "scratch"
        self.shard = self.scratch / "tdb-shard-0"
        self.shard.mkdir(parents=True)
        self.command = Path(temp.name) / "server"
        self.command.write_text(STAND_IN.replace("@SCRATCH@", str(self.scratch)), encoding="utf-8")
        self.command.chmod(0o755)

    def _run(self, backup_rc=0, verify_rc=0, extra=()):
        job = one(render(*DRILL, *extra), "CronJob", "tdb-backup-verify")["spec"]["jobTemplate"]["spec"]
        (drill,) = job["template"]["spec"]["containers"]
        script = drill["command"][-1]
        self.assertIn("/usr/local/bin/trajectdb", script)
        for old, new in (
            ("/usr/local/bin/trajectdb", str(self.command)), ("/scratch/", f"{self.scratch}/"), ("sleep 5", "sleep 0.1"),
        ):
            script = script.replace(old, new)
        env = {e["name"]: e["value"] for e in drill["env"] if "value" in e}
        env.update(PATH=os.environ["PATH"], BACKUP_RC=str(backup_rc), VERIFY_RC=str(verify_rc))
        return subprocess.run([*drill["command"][:-1], script], env=env, capture_output=True, text=True, timeout=30)

    def _directory(self, name, age_secs):
        path = self.shard / name
        path.mkdir()
        (path / "BACKUP_MANIFEST.json").write_text("{}", encoding="utf-8")
        then = time.time() - age_secs
        os.utime(path, (then, then))
        return path

    def _left(self):
        return sorted(p.name for p in self.shard.iterdir())

    def test_a_timed_out_backup_leaves_no_copy(self):
        res = self._run(backup_rc=7)
        self.assertEqual(res.returncode, 7, res.stderr)
        self.assertEqual(self._left(), [])
        time.sleep(1.5)
        self.assertEqual(self._left(), [])

    def test_a_failed_check_and_a_killed_run_are_cleaned_up(self):
        with self.subTest("failed check"):
            res = self._run(verify_rc=3)
            self.assertEqual(res.returncode, 3, res.stderr)
            self.assertEqual(self._left(), [])
        with self.subTest("copy of a killed run"):
            self._directory("verify-20260101T000000Z", age_secs=2 * 3600)
            self._directory("retained-01", age_secs=2 * 3600)
            self._directory("verify-by-hand", age_secs=2 * 3600)
            # A second drill, started by hand, may still be checking this one.
            self._directory("verify-20260101T010000Z", age_secs=60)
            res = self._run()
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(self._left(), ["retained-01", "verify-20260101T010000Z", "verify-by-hand"])
        with self.subTest("the age follows the deadline of the Job"):
            for age_secs, kept in ((5, True), (180, False)):
                os.utime(self.shard / "verify-20260101T010000Z", (time.time() - age_secs,) * 2)
                res = self._run(extra=["--set", "backupVerify.activeDeadlineSeconds=30"])
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertEqual("verify-20260101T010000Z" in self._left(), kept)
            self.assertEqual(self._left(), ["retained-01", "verify-by-hand"])


if __name__ == "__main__":
    unittest.main()
