#!/usr/bin/env python3
"""Servers started by the sandbox tools do not inherit a deployment from the calling shell."""

import importlib.util
import json
import os
import re
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
SRC = HERE.parents[1] / "src"


def _load(name, filename):
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, HERE / filename)
        sys.modules[name] = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sys.modules[name])
    return sys.modules[name]


harness = _load("harness_env_mod", "run_full_sandbox_validation.py")
verifier = _load("verifier_env_mod", "shadow_cutover_verifier.py")

DEPLOYMENT = {
    "TRAJECTDB_OBJECT_STORE": "s3://a-real-bucket/prefix",
    "TRAJECTDB_STATELESS_S3": "true",
    "TRAJECTDB_OBJECT_STORE_PRIMARY": "true",
    "TRAJECTDB_API_KEYS": "admin:key",
    "TRAJECTDB_URL": "https://a-real-cluster:4318",
    "AWS_ACCESS_KEY_ID": "id",
    "AWS_SECRET_ACCESS_KEY": "secret",
    "AWS_WEB_IDENTITY_TOKEN_FILE": "/var/run/token",
    "S3_ENDPOINT_URL": "https://s3.example.internal",
    "GCS_ACCESS_TOKEN": "token",
    "GCE_METADATA_HOST": "metadata.example.internal",
    "STORAGE_EMULATOR_HOST": "https://storage.example.internal",
    "VAULT_TOKEN": "token",
    "POD_NAME": "trajectdb-shard-0",
}
BASICS = {"PATH": os.environ.get("PATH", ""), "HOME": "/home/me", "TMPDIR": "/scratch", "LC_ALL": "C", "RUST_BACKTRACE": "1"}


@unittest.skipUnless(os.name == "posix", "the stand-in binary is a script with a shebang line")
class TestChildEnvironment(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.binary = self.dir / "trajectdb"
        self.binary.write_text(
            f"#!{sys.executable}\nimport json, os, sys\nsys.stdout.write(json.dumps(dict(os.environ)))\n",
            encoding="utf-8",
        )
        self.binary.chmod(0o755)

    def _check(self, seen, extra=()):
        self.assertEqual({k for k in DEPLOYMENT if k in seen} - set(extra), set())
        for key, value in BASICS.items():
            self.assertEqual(seen.get(key), value, key)

    def test_harness_servers_and_cli_calls(self):
        gate_env = {"TRAJECTDB_STATELESS_MANIFEST_POLL_TTL_MS": "0", "TRAJECTDB_API_KEYS": "sandbox:key"}
        # The harness creates its own folder below TMPDIR, so let it do that before TMPDIR is replaced.
        sandbox = harness.SandboxManager()
        self.addCleanup(sandbox.cleanup)
        with mock.patch.dict(os.environ, {**DEPLOYMENT, **BASICS}, clear=True):
            proc, log = sandbox.spawn("server", [str(self.binary), "serve"], env=gate_env)
            self.assertEqual(proc.wait(timeout=30), 0)
            cli = harness.run_cli(self.binary, ["migrate", "up"], env={"TRAJECTDB_API_KEY": "sandbox"})
            plain = harness.run_cli(self.binary, ["--version"])
        served = json.loads(log.read_text(encoding="utf-8"))
        self._check(served, extra=gate_env)
        # Variables that a gate sets on purpose arrive, also when the shell has another value.
        self.assertEqual({k: served.get(k) for k in gate_env}, gate_env)
        called = json.loads(cli.stdout)
        self._check(called)
        self.assertEqual(called["TRAJECTDB_API_KEY"], "sandbox")
        self._check(json.loads(plain.stdout))

    def test_self_test_nodes_of_the_cutover_verifier(self):
        node = verifier.EphemeralTrajectDbNode(self.binary, "baseline")
        self.addCleanup(node.stop)
        with mock.patch.dict(os.environ, {**DEPLOYMENT, **BASICS}, clear=True):
            # The stand-in prints its environment and exits, which start() reports as an early exit.
            with self.assertRaisesRegex(RuntimeError, "exited prematurely"):
                node.start(startup_timeout_secs=30.0)
        self._check(json.loads(node.proc.stdout.read().decode("utf-8")))

    def test_no_inherited_variable_is_a_server_setting(self):
        started = time.monotonic()
        names = set()
        for path in SRC.rglob("*.rs"):
            text = path.read_text(encoding="utf-8")
            names.update(re.findall(r'env::var(?:_os)?\(\s*"([A-Za-z0-9_]+)"', text))
            names.update(re.findall(r'(?:val|bool)_or_env\(\s*"[^"]*",\s*"([A-Za-z0-9_]+)"', text))
        self.assertGreater(len(names), 100, f"scan of {SRC} found too few settings")
        self.assertLess(time.monotonic() - started, 60)
        for tool in (harness, verifier):
            with mock.patch.dict(os.environ, dict.fromkeys(names, "x"), clear=True):
                self.assertEqual(tool.clean_child_env(), {})


if __name__ == "__main__":
    unittest.main()
