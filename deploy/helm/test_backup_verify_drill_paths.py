#!/usr/bin/env python3
"""TRA-161: the backup-verify drill takes named backups under each shard's own mounted root.

Online `trajectdb backup --url` accepts only a plain backup name, which the shard resolves under its
`--copy-allowed-dir`. With backupVerify enabled, the chart mounts the shared claim at /scratch in the
shard pods and in the CronJob and sets each shard's `--copy-allowed-dir` to /scratch/$(POD_NAME).
The CronJob passes only the name and verifies /scratch/<release>-shard-N/<name>, which is that
pod's directory on the claim. The online backup endpoint refuses unauthenticated servers, so the
drill also requires auth.enabled=true.

CI runs every deploy/helm/test_*.py in the container-and-k8s job, where the helm CLI is installed.
"""

import re
import shutil
import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
CHART_DIR = REPO_ROOT / "deploy" / "helm" / "trajectdb"
VALUES_FILE = CHART_DIR / "values.yaml"
BACKUP_GUIDE = REPO_ROOT / "docs" / "operations" / "backup-restore-pitr.md"
DRILL = ("--set", "backupVerify.enabled=true", "--set", "backupVerify.sharedBackupClaimName=shared")


class TestBackupVerifyDrillPathsStatic(unittest.TestCase):
    """Checks that run without the helm CLI."""

    def test_values_and_guide_name_the_per_pod_root(self):
        values = VALUES_FILE.read_text(encoding="utf-8")
        comment = values.split("\nbackupVerify:", 1)[0].rsplit("\n\n", 1)[1]
        self.assertIn("Requires auth.enabled", comment)
        self.assertIn("/scratch/<pod-name>", comment)
        guide = BACKUP_GUIDE.read_text(encoding="utf-8")
        self.assertIn("The drill requires `auth.enabled=true`", guide)
        self.assertIn("`--copy-allowed-dir /scratch/<pod-name>`", guide)
        self.assertIn("`BACKUP_ROOT=/scratch/trajectdb-shard-0`", guide)


@unittest.skipUnless(shutil.which("helm"), "helm CLI not installed")
class TestBackupVerifyDrillPathsRender(unittest.TestCase):
    """`helm template` points the drill's backup names at each shard's server-side root."""

    def _run(self, *extra_args, release="trajectdb"):
        cmd = ["helm", "template", release, str(CHART_DIR), *extra_args]
        return subprocess.run(cmd, capture_output=True, text=True, cwd=str(REPO_ROOT))

    def _render(self, *extra_args, release="trajectdb"):
        res = self._run(*extra_args, release=release)
        self.assertEqual(res.returncode, 0, res.stderr)
        return res.stdout

    def _doc(self, rendered, kind, name):
        docs = [
            d for d in re.split(r"(?m)^---$", rendered)
            if re.search(rf"(?m)^kind: {kind}$", d) and re.search(rf"(?m)^  name: {re.escape(name)}$", d)
        ]
        self.assertEqual(len(docs), 1, f"expected exactly one {kind} named {name}")
        return docs[0]

    def _args(self, doc):
        block = re.search(r"(?m)^( +)args:\n((?:\1  - .*\n)+)", doc)
        self.assertIsNotNone(block, f"no args list in:\n{doc}")
        return re.findall(r"(?m)^ +- (.*)$", block.group(2))

    def assert_claim_mounted_at_scratch(self, doc):
        # The shard names this volume backup-scratch and the CronJob names it scratch.
        volumes = re.findall(r'(?m)^ +- name: (\S+)\n +persistentVolumeClaim:\n +claimName: "shared"$', doc)
        self.assertEqual(len(volumes), 1, f"expected one volume for claim shared in:\n{doc}")
        self.assertRegex(doc, rf"(?m)^ +- name: {re.escape(volumes[0])}\n +mountPath: /scratch$")

    def test_default_install_sets_no_copy_root(self):
        shard = self._doc(self._render(), "StatefulSet", "trajectdb-shard")
        self.assertNotIn("--copy-allowed-dir", self._args(shard))
        self.assertNotIn("/scratch", shard)

    def test_drill_names_backups_under_each_shard_root(self):
        for release in ("trajectdb", "tdb"):
            with self.subTest(release=release):
                out = self._render(*DRILL, release=release)
                shard = self._doc(out, "StatefulSet", f"{release}-shard")
                cron = self._doc(out, "CronJob", f"{release}-backup-verify")
                for doc in (shard, cron):
                    self.assert_claim_mounted_at_scratch(doc)
                args = self._args(shard)
                self.assertEqual(args.count("--copy-allowed-dir"), 1, args)
                self.assertEqual(args[args.index("--copy-allowed-dir") + 1], "/scratch/$(POD_NAME)", args)
                # Pod N of the StatefulSet is <release>-shard-N, so BACKUP_DIR is that pod's root.
                self.assertIn('BACKUP_NAME="verify-${RUN_TS}"', cron)
                self.assertIn(f'BACKUP_DIR="/scratch/{release}-shard-${{SHARD_IDX}}/${{BACKUP_NAME}}"', cron)
                self.assertRegex(
                    cron,
                    r'/usr/local/bin/trajectdb backup \\\n +--url "\$\{SHARD_URL\}" \\\n'
                    r' +--out "\$\{BACKUP_NAME\}" \\\n',
                )
                # The online CLI rejects a path for --out.
                self.assertNotIn('--out "${BACKUP_DIR}"', cron)
                self.assertIn("--api-key-file /etc/trajectdb/auth/api-keys", cron)
                self.assertIn('verify-backup --backup "${BACKUP_DIR}"', cron)
                self.assertIn('rm -rf "${BACKUP_DIR}"', cron)

    def test_drill_requires_auth(self):
        res = self._run(*DRILL, "--set", "auth.enabled=false")
        self.assertNotEqual(res.returncode, 0, res.stdout)
        self.assertIn("backupVerify requires auth.enabled=true", res.stderr)


if __name__ == "__main__":
    unittest.main()
