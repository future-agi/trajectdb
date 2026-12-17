"""Exercise the Phase 4 rollback guard with an isolated output directory and a fake kubectl.

tests/e2e_v112_stateless_readers_cutover.rs runs this file during `cargo test`.
"""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

OVERRIDE = "--allow-post-trajectdb-only-rollback"


class RollbackTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.plan = self.root / "phase4_cutover_trajectdb-only.json"
        self.calls = self.root / "calls"
        stub = self.root / "kubectl"
        stub.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$CALLS"\n')
        stub.chmod(0o700)

    def invoke(self, stage, *flags):
        return subprocess.run(
            [
                sys.executable, str(Path(__file__).with_name("cutover_pipeline.py")),
                "phase4-cutover", "--stage", stage, "--coord-http-url", "",
                "--out-dir", str(self.root), *flags,
            ],
            env={"PATH": str(self.root), "CALLS": str(self.calls)},
            capture_output=True, text=True, timeout=30,
        )

    def test_requires_acknowledgement_after_execute(self):
        self.plan.write_text(json.dumps({"stage": "trajectdb-only", "mode": "EXECUTE"}))
        denied = self.invoke("rollback", "--execute")
        self.assertNotEqual(denied.returncode, 0)
        self.assertIn("ClickHouse has missed writes", denied.stderr)
        for prefix in ("--allow", "--allow-post"):
            with self.subTest(prefix=prefix):
                abbreviated = self.invoke("rollback", "--execute", prefix)
                self.assertNotEqual(abbreviated.returncode, 0)
        self.assertFalse(self.calls.exists())

        allowed = self.invoke("rollback", "--execute", OVERRIDE)
        self.assertEqual(allowed.returncode, 0, allowed.stderr)
        self.assertIn("ClickHouse has missed writes", allowed.stderr)
        self.assertIn("TRAJECTDB_TENANT_RAMP_PCT=0", self.calls.read_text())
        self.assertIn("TRAJECTDB_DUAL_WRITE_ENABLED=true", self.calls.read_text())
        record = json.loads((self.root / "phase4_cutover_rollback.json").read_text())
        self.assertIs(record["allow_post_trajectdb_only_rollback"], True)

    def test_legacy_dry_run_does_not_block(self):
        self.plan.write_text(json.dumps({"stage": "trajectdb-only", "mode": "DRY_RUN"}))
        result = self.invoke("rollback", "--execute")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("TRAJECTDB_TENANT_RAMP_PCT=0", self.calls.read_text())
        record = json.loads((self.root / "phase4_cutover_rollback.json").read_text())
        self.assertIs(record["allow_post_trajectdb_only_rollback"], False)

    def test_preview_cannot_erase_executed_stage(self):
        execute = self.invoke("trajectdb-only", "--execute")
        self.assertEqual(execute.returncode, 0, execute.stderr)
        self.assertIn("TRAJECTDB_DUAL_WRITE_ENABLED=false", self.calls.read_text())
        preview = self.invoke("trajectdb-only")
        self.assertEqual(preview.returncode, 0, preview.stderr)
        self.assertEqual(json.loads(self.plan.read_text())["mode"], "EXECUTE")
        self.assertNotEqual(self.invoke("rollback").returncode, 0)
        self.assertNotEqual(self.invoke("rollback", "--execute").returncode, 0)
        self.assertEqual(len(self.calls.read_text().splitlines()), 1)

    def test_preview_alone_allows_rollback(self):
        self.assertEqual(self.invoke("trajectdb-only").returncode, 0)
        self.assertFalse(self.calls.exists())
        self.assertFalse(self.plan.exists())
        result = self.invoke("rollback", "--execute")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("TRAJECTDB_DUAL_WRITE_ENABLED=true", self.calls.read_text())

    def test_invalid_history_is_not_a_dry_run(self):
        for broken in ["{", "{}", '{"mode": "other"}', "[]", '"EXECUTE"']:
            with self.subTest(history=broken):
                self.plan.write_text(broken)
                for flags in (("--execute",), ("--execute", OVERRIDE), ()):
                    result = self.invoke("rollback", *flags)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("history", result.stderr)
                self.assertFalse(self.calls.exists())

    def test_override_applies_only_to_rollback(self):
        for stage in ("5pct", "25pct", "100pct", "trajectdb-only"):
            with self.subTest(stage=stage):
                result = self.invoke(stage, "--execute", OVERRIDE)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("applies only to --stage rollback", result.stderr)
        self.assertFalse(self.calls.exists())


if __name__ == "__main__":
    unittest.main()
