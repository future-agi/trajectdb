#!/usr/bin/env python3
"""Unit tests for TrajectDB Helm chart Mesh-TLS security defaults, Multi-Raft guards, and upgrade safety."""

import glob
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
CHART_DIR = REPO_ROOT / "deploy" / "helm" / "trajectdb"
VALUES_FILE = CHART_DIR / "values.yaml"
V1_12_0_VALUES_FILE = REPO_ROOT / "deploy" / "helm" / "fixtures" / "v1.12.0-values.yaml"
LEGACY_SHARED_LEAF_VALUES_FILE = (
    REPO_ROOT / "deploy" / "helm" / "fixtures" / "pre-per-pod-certs-values.yaml"
)
K8S_DOC = REPO_ROOT / "docs" / "operations" / "kubernetes.md"


class TestHelmValuesStatic(unittest.TestCase):
    """Static checks that run even when helm CLI is unavailable."""

    def test_secure_mesh_tls_defaults_match_k8s_docs(self):
        values_text = VALUES_FILE.read_text(encoding="utf-8")
        doc_text = K8S_DOC.read_text(encoding="utf-8")

        block = re.search(r"^meshTls:\n((?:[ \t]+.*\n|[ \t]*\n)*)", values_text, re.M)
        self.assertIsNotNone(block)
        self.assertRegex(block.group(1), r"(?m)^  perPodCerts: true\b")
        self.assertIn('existingSecret: "trajectdb-mesh-tls"', values_text)
        self.assertIn('coordinatorSecret: "trajectdb-coordinator-mesh-tls"', values_text)
        self.assertIn('readersSecret: "trajectdb-readers-mesh-tls"', values_text)
        self.assertIn('backupVerifySecret: "trajectdb-backup-mesh-tls"', values_text)
        self.assertIn('podManagementPolicy: "Parallel"', values_text)

        for secret_name in (
            "trajectdb-mesh-tls",
            "trajectdb-coordinator-mesh-tls",
            "trajectdb-readers-mesh-tls",
            "trajectdb-backup-mesh-tls",
        ):
            self.assertIn(secret_name, doc_text)

    def test_pod_management_policy_upgrade_guidance_pins_live_value(self):
        """TRA-409: podManagementPolicy is immutable, and charts 4da7aed..942be89 rendered OrderedReady
        for multiRaft. The chart now defaults to Parallel, so every upgrade path must tell operators to
        read the live value and pin it, and nothing may claim upgrades never hit the rejection."""
        live_read = "{.spec.podManagementPolicy}"
        pin_flag = "shards.podManagementPolicy"

        notes = (CHART_DIR / "templates" / "NOTES.txt").read_text(encoding="utf-8")
        notes_lines = [line for line in notes.splitlines() if "podManagementPolicy" in line]
        self.assertTrue(notes_lines, "NOTES.txt must explain podManagementPolicy on upgrade")
        for line in notes_lines:
            self.assertNotRegex(line.lower(), r"\bnever\b", f"NOTES.txt overclaims upgrade safety: {line}")
        self.assertTrue(any(live_read in line for line in notes_lines), "NOTES.txt must show how to read the live value")

        values_text = VALUES_FILE.read_text(encoding="utf-8")
        shards_block = re.search(r"^shards:\n((?:[ \t]+.*\n|[ \t]*\n)*)", values_text, re.M)
        self.assertIsNotNone(shards_block)
        self.assertIn(live_read, shards_block.group(1))
        self.assertIn("OrderedReady", shards_block.group(1))
        self.assertNotRegex(shards_block.group(1).lower(), r"\bnever\b")

        prod_doc = (REPO_ROOT / "docs" / "operations" / "production-deployment.md").read_text(encoding="utf-8")
        self.assertIn(live_read, prod_doc)
        self.assertIn(f"--set {pin_flag}=", prod_doc)

        # The sandbox overlay is Multi-Raft and is applied with `helm upgrade --install`.
        sandbox = (REPO_ROOT / "deploy" / "k8s-sandbox" / "trajectdb-values-sandbox.yaml").read_text(encoding="utf-8")
        self.assertRegex(sandbox, r"(?m)^multiRaft:\n  enabled: true$")
        self.assertIn("helm upgrade --install", sandbox)
        self.assertIn(live_read, sandbox)
        self.assertIn(f"--set {pin_flag}=", sandbox)

    def test_mesh_tls_upgrade_compat_helper_and_docs(self):
        helpers_text = (CHART_DIR / "templates" / "_helpers.tpl").read_text(encoding="utf-8")
        shards_text = (CHART_DIR / "templates" / "shards.yaml").read_text(encoding="utf-8")
        upgrades_text = (REPO_ROOT / "docs" / "operations" / "upgrades.md").read_text(encoding="utf-8")

        self.assertIn('define "trajectdb.meshTlsPerPod"', helpers_text)
        self.assertIn(".Release.IsUpgrade", helpers_text)
        self.assertIn('lookup "v1" "Secret"', helpers_text)
        self.assertIn('include "trajectdb.meshTlsPerPod"', shards_text)
        self.assertIn("### Helm mesh TLS secrets {#mesh-tls}", upgrades_text)
        self.assertIn("--set meshTls.perPodCerts=false", upgrades_text)
        self.assertNotIn("helm diff", upgrades_text)

    @staticmethod
    def _parse_values_keys(values_text: str) -> set[tuple[str, ...]]:
        keys: set[tuple[str, ...]] = set()
        stack: list[tuple[int, str]] = []
        for raw in values_text.splitlines():
            line = raw.split("#", 1)[0].rstrip()
            if not line.strip():
                continue
            m = re.match(r"^( *)([A-Za-z0-9_]+):", line)
            if not m:
                continue
            indent, key = len(m.group(1)), m.group(2)
            while stack and stack[-1][0] >= indent:
                stack.pop()
            stack.append((indent, key))
            keys.add(tuple(k for _, k in stack))
        return keys

    @staticmethod
    def _find_unguarded_dereferences(base_keys: set[tuple[str, ...]]) -> list[str]:
        unguarded: list[str] = []
        for tmpl in sorted((CHART_DIR / "templates").iterdir()):
            text = tmpl.read_text(encoding="utf-8")
            for lineno, line in enumerate(text.splitlines(), 1):
                for m in re.finditer(r"\$?\.Values((?:\.[A-Za-z0-9_]+)+)", line):
                    parts = tuple(m.group(1).lstrip(".").split("."))
                    if parts in base_keys:
                        continue
                    parent_exists = len(parts) == 1 or parts[:-1] in base_keys
                    if not parent_exists and parts[0] != "pgMirror":
                        unguarded.append(f"{tmpl.name}:{lineno}: .Values.{'.'.join(parts)}")
        return unguarded

    def test_v1_12_0_reuse_values_fixture_and_nil_map_guards(self):
        """Every nested map added to values.yaml after v1.12.0 (and after pre-perPodCerts
        releases) must be nil-safe in templates so `helm upgrade --reuse-values` renders
        without nil-pointer errors."""
        self.assertTrue(V1_12_0_VALUES_FILE.is_file(), "missing v1.12.0 values fixture")
        self.assertTrue(
            LEGACY_SHARED_LEAF_VALUES_FILE.is_file(),
            "missing pre-per-pod-certs values fixture",
        )
        fixture_text = V1_12_0_VALUES_FILE.read_text(encoding="utf-8")
        legacy_text = LEGACY_SHARED_LEAF_VALUES_FILE.read_text(encoding="utf-8")

        # When the v1.12.0 tag is present locally, confirm the fixture matches it byte-for-byte.
        tag_check = subprocess.run(
            ["git", "rev-parse", "--verify", "--quiet", "v1.12.0"],
            capture_output=True,
            text=True,
            cwd=str(REPO_ROOT),
        )
        if tag_check.returncode == 0:
            v112_from_git = subprocess.check_output(
                ["git", "show", "v1.12.0:deploy/helm/trajectdb/values.yaml"],
                text=True,
                cwd=str(REPO_ROOT),
            )
            self.assertEqual(fixture_text, v112_from_git)

        # Published v1.12.0 values.yaml predates shards.rolesCheck, readers.persistence, and pgMirror.spill.
        v112_keys = self._parse_values_keys(fixture_text)
        for absent_path in (
            ("shards", "rolesCheck"),
            ("readers", "persistence"),
            ("pgMirror", "spill"),
        ):
            self.assertNotIn(
                absent_path,
                v112_keys,
                f"v1.12.0 values.yaml did not define {'.'.join(absent_path)}",
            )
        unguarded_v112 = self._find_unguarded_dereferences(v112_keys)
        self.assertEqual(
            unguarded_v112,
            [],
            f"unguarded post-v1.12.0 map dereferences: {unguarded_v112}",
        )

        # Pre-perPodCerts legacy values.yaml predates meshTls.perPodCerts/csi, startupProbes, stateDir, and pgMirror.
        legacy_keys = self._parse_values_keys(legacy_text)
        for absent_path in (
            ("meshTls", "perPodCerts"),
            ("meshTls", "csi"),
            ("shards", "startupProbe"),
            ("coordinator", "stateDir"),
            ("readers", "startupProbe"),
            ("pgMirror",),
        ):
            self.assertNotIn(
                absent_path,
                legacy_keys,
                f"pre-per-pod-certs values.yaml did not define {'.'.join(absent_path)}",
            )

        unguarded_legacy = self._find_unguarded_dereferences(legacy_keys)
        self.assertEqual(
            unguarded_legacy,
            [],
            f"unguarded post-legacy map dereferences: {unguarded_legacy}",
        )

        # Verify pgMirror blocks themselves guard nil .Values.pgMirror at entry.
        for name in ("pg-mirror-deployment.yaml", "networkpolicy.yaml"):
            text = (CHART_DIR / "templates" / name).read_text(encoding="utf-8")
            self.assertNotIn("if .Values.pgMirror.enabled", text, f"{name} must guard nil .Values.pgMirror")
            self.assertIn('dig "enabled" false (.Values.pgMirror | default dict)', text)


@unittest.skipUnless(shutil.which("helm"), "helm CLI not installed")
class TestHelmRenderSecurityAndUpgrade(unittest.TestCase):
    """Live helm lint & template assertions for Mesh-TLS isolation and StatefulSet upgrade safety."""

    def _helm_template(self, *extra_args: str) -> subprocess.CompletedProcess:
        cmd = ["helm", "template", "trajectdb", str(CHART_DIR), *extra_args]
        return subprocess.run(cmd, capture_output=True, text=True, cwd=str(REPO_ROOT))

    def _helm_template_with_base_values(
        self, base_values: Path, *extra_args: str
    ) -> subprocess.CompletedProcess:
        """Render the chart using `base_values` as its values.yaml, matching Helm's
        `helm upgrade --reuse-values` behavior (where `chart.Values` is replaced by the
        prior release's coalesced values instead of the new chart's defaults)."""
        with tempfile.TemporaryDirectory() as tmpdir:
            chart_copy = Path(tmpdir) / "trajectdb"
            shutil.copytree(CHART_DIR, chart_copy)
            shutil.copyfile(base_values, chart_copy / "values.yaml")
            cmd = ["helm", "template", "trajectdb", str(chart_copy), *extra_args]
            return subprocess.run(cmd, capture_output=True, text=True, cwd=str(REPO_ROOT))

    def _shard_statefulset(self, rendered: str) -> str:
        docs = [
            d for d in re.split(r"(?m)^---$", rendered)
            if re.search(r"(?m)^kind: StatefulSet$", d) and re.search(r"(?m)^  name: trajectdb-shard$", d)
        ]
        self.assertEqual(len(docs), 1, "expected exactly one shard StatefulSet")
        return docs[0]

    def test_lint_and_template_all_overlays(self):
        overlays = (
            [None]
            + sorted(glob.glob(str(CHART_DIR / "values" / "*.yaml")))
            + [str(REPO_ROOT / "deploy" / "k8s-sandbox" / "trajectdb-values-sandbox.yaml")]
        )
        for overlay in overlays:
            with self.subTest(overlay=overlay or "<default>"):
                lint_cmd = ["helm", "lint", str(CHART_DIR), "--strict"]
                extra = []
                if overlay:
                    lint_cmd.extend(["-f", overlay])
                    extra = ["-f", overlay]
                lint = subprocess.run(lint_cmd, capture_output=True, text=True, cwd=str(REPO_ROOT))
                self.assertEqual(lint.returncode, 0, lint.stdout + lint.stderr)
                rendered = self._helm_template(*extra)
                self.assertEqual(rendered.returncode, 0, rendered.stderr)

    def test_default_install_uses_per_pod_secret_and_dedicated_role_secrets(self):
        res = self._helm_template(
            "--set", "readers.enabled=true",
            "--set", "backupVerify.enabled=true",
            "--set", "backupVerify.sharedBackupClaimName=backup-pvc",
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        out = res.stdout
        self.assertIn("secretName: trajectdb-mesh-tls", out)
        self.assertIn("/etc/trajectdb/mesh-tls/$(POD_NAME).crt", out)
        self.assertIn("/etc/trajectdb/mesh-tls/$(POD_NAME).key", out)
        self.assertIn("secretName: trajectdb-coordinator-mesh-tls", out)
        self.assertIn("secretName: trajectdb-readers-mesh-tls", out)
        self.assertIn("secretName: trajectdb-backup-mesh-tls", out)
        self.assertNotIn("csi.cert-manager.io", out)

    def test_upgrade_with_unset_per_pod_certs_keeps_v1_12_shared_leaf(self):
        """Render against both legacy pre-perPodCerts values and the published v1.12.0
        values.yaml as base chart values (as Helm's `--reuse-values` does): all post-release
        nested maps are absent, upgrades render cleanly without nil-pointer errors, and
        pre-perPodCerts upgrades keep the shared leaf when multiRaft.enabled=false."""
        # 1. Default legacy release upgraded with --reuse-values (no overrides at all).
        res = self._helm_template_with_base_values(LEGACY_SHARED_LEAF_VALUES_FILE, "--is-upgrade")
        self.assertEqual(res.returncode, 0, res.stderr)
        shard = self._shard_statefulset(res.stdout)
        self.assertRegex(shard, r"- --tls-cert\n\s+- /etc/trajectdb/mesh-tls/tls\.crt\n")
        self.assertRegex(shard, r"- --tls-key\n\s+- /etc/trajectdb/mesh-tls/tls\.key\n")
        self.assertIn("--client-cert /etc/trajectdb/mesh-tls/tls.crt", shard)
        self.assertIn("--client-key /etc/trajectdb/mesh-tls/tls.key", shard)
        self.assertNotIn("$(POD_NAME).crt", shard)
        self.assertNotIn("${POD_NAME}.crt", shard)
        self.assertRegex(shard, r"startupProbe:\n(?:\s+.*\n)*?\s+periodSeconds: 5\n\s+failureThreshold: 60\n")
        self.assertIn("secretName: trajectdb-mesh-tls", shard)
        self.assertIn("secretName: trajectdb-mesh-tls", self._coordinator_deployment(res.stdout))
        self.assertNotIn("name: trajectdb-pg-mirror", res.stdout)

        # 2. Legacy release with optional features enabled (raft off, readers + HPA,
        # backupVerify, PrometheusRule) also renders cleanly with --reuse-values.
        full_legacy = self._helm_template_with_base_values(
            LEGACY_SHARED_LEAF_VALUES_FILE,
            "--is-upgrade",
            "--set", "raft.enabled=false",
            "--set", "readers.enabled=true",
            "--set", "readers.hpa.enabled=true",
            "--set", "backupVerify.enabled=true",
            "--set", "backupVerify.sharedBackupClaimName=backup-pvc",
            "--set", "monitoring.prometheusRule.enabled=true",
        )
        self.assertEqual(full_legacy.returncode, 0, full_legacy.stderr)
        for kind, name in (
            ("StatefulSet", "trajectdb-shard"),
            ("Deployment", "trajectdb-coordinator"),
            ("StatefulSet", "trajectdb-readers"),
            ("CronJob", "trajectdb-backup-verify"),
        ):
            doc = self._rendered_doc(full_legacy.stdout, kind, name)
            self.assertIn("secretName: trajectdb-mesh-tls", doc)
        readers = self._rendered_doc(full_legacy.stdout, "StatefulSet", "trajectdb-readers")
        self.assertRegex(readers, r"startupProbe:\n(?:\s+.*\n)*?\s+periodSeconds: 5\n\s+failureThreshold: 60\n")
        self.assertRegex(readers, r"- --data\n\s+- /data\n")
        coord = self._coordinator_deployment(full_legacy.stdout)
        self.assertRegex(coord, r'- name: TRAJECTDB_REBALANCE_REQUIRE_STATE_DIR\n\s+value: "true"')
        self.assertNotRegex(coord, r"(?m)^  strategy:")

        # 3. Fresh install without perPodCerts still defaults to per-pod certs.
        fresh = self._helm_template_with_base_values(LEGACY_SHARED_LEAF_VALUES_FILE)
        self.assertEqual(fresh.returncode, 0, fresh.stderr)
        self.assertIn("/etc/trajectdb/mesh-tls/$(POD_NAME).crt", self._shard_statefulset(fresh.stdout))

        # 4. Multi-Raft upgrade with legacy values still fails closed with migration guidance.
        mr = self._helm_template_with_base_values(
            LEGACY_SHARED_LEAF_VALUES_FILE,
            "--is-upgrade",
            "--set", "multiRaft.enabled=true",
        )
        self.assertNotEqual(mr.returncode, 0)
        self.assertIn("perPodCerts=true", mr.stderr)
        self.assertIn("docs/operations/upgrades.md#mesh-tls", mr.stderr)

        # 5. Multi-Raft upgrade with legacy values succeeds once explicit per-pod certs and
        # dedicated role Secrets are provided.
        mr_ok = self._helm_template_with_base_values(
            LEGACY_SHARED_LEAF_VALUES_FILE,
            "--is-upgrade",
            "--set", "multiRaft.enabled=true",
            "--set", "meshTls.perPodCerts=true",
            "--set", "meshTls.coordinatorSecret=coord-mesh",
            "--set", "meshTls.readersSecret=readers-mesh",
            "--set", "meshTls.backupVerifySecret=backup-mesh",
        )
        self.assertEqual(mr_ok.returncode, 0, mr_ok.stderr)
        self.assertIn("/etc/trajectdb/mesh-tls/$(POD_NAME).crt", self._shard_statefulset(mr_ok.stdout))
        self.assertIn("secretName: coord-mesh", self._coordinator_deployment(mr_ok.stdout))

        # 6. Published v1.12.0 release upgraded with --reuse-values (including optional
        # readers, HPA, pgMirror, backupVerify, and PrometheusRule) renders cleanly without
        # nil-pointer errors on post-v1.12.0 maps (shards.rolesCheck, readers.persistence, pgMirror.spill).
        v112_default = self._helm_template_with_base_values(V1_12_0_VALUES_FILE, "--is-upgrade")
        self.assertEqual(v112_default.returncode, 0, v112_default.stderr)
        self.assertIn("/etc/trajectdb/mesh-tls/$(POD_NAME).crt", self._shard_statefulset(v112_default.stdout))

        v112_full = self._helm_template_with_base_values(
            V1_12_0_VALUES_FILE,
            "--is-upgrade",
            "--set", "readers.enabled=true",
            "--set", "readers.hpa.enabled=true",
            "--set", "pgMirror.enabled=true",
            "--set", "pgMirror.credentialsSecret=pg-mirror-creds",
            "--set", "backupVerify.enabled=true",
            "--set", "backupVerify.sharedBackupClaimName=backup-pvc",
            "--set", "monitoring.prometheusRule.enabled=true",
        )
        self.assertEqual(v112_full.returncode, 0, v112_full.stderr)
        v112_readers = self._rendered_doc(v112_full.stdout, "StatefulSet", "trajectdb-readers")
        self.assertRegex(v112_readers, r"- --data\n\s+- /data\n")
        self.assertIn('storage: "10Gi"', v112_readers)
        v112_pg = self._rendered_doc(v112_full.stdout, "Deployment", "trajectdb-pg-mirror")
        self.assertIn('sizeLimit: "8192Mi"', v112_pg)
        self.assertIn("ephemeral-storage: 8192Mi", v112_pg)

    def test_multiraft_keeps_parallel_pod_management_policy_by_default(self):
        res = self._helm_template("--set", "multiRaft.enabled=true")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertRegex(self._shard_statefulset(res.stdout), r"(?m)^  podManagementPolicy: Parallel$")
        self.assertNotIn("podManagementPolicy: OrderedReady", res.stdout)

    def _rendered_doc(self, rendered: str, kind: str, name: str) -> str:
        docs = [
            d for d in re.split(r"(?m)^---$", rendered)
            if re.search(rf"(?m)^kind: {kind}$", d) and re.search(rf"(?m)^  name: {re.escape(name)}$", d)
        ]
        self.assertEqual(len(docs), 1, f"expected exactly one {kind} {name}")
        return docs[0]

    def _reader_prefix_list(self, rendered: str) -> str:
        """Return the reader prefix list after checking that the ConfigMap key, the reader env and
        the reader's --object-store-prefixes argument all carry the same value."""
        config = self._rendered_doc(rendered, "ConfigMap", "trajectdb-config")
        key = re.search(r'(?m)^  TRAJECTDB_READER_PREFIXES: "([^"]*)"$', config)
        self.assertIsNotNone(key, "readers.enabled=true must render TRAJECTDB_READER_PREFIXES")
        readers = self._rendered_doc(rendered, "StatefulSet", "trajectdb-readers")
        self.assertRegex(
            readers,
            r"- name: TRAJECTDB_OBJECT_STORE_PREFIXES\n\s+valueFrom:\n\s+configMapKeyRef:\n"
            r"\s+name: trajectdb-config\n\s+key: TRAJECTDB_READER_PREFIXES\n",
        )
        arg = re.search(r'- --object-store-prefixes\n\s+- "([^"]*)"\n', readers)
        self.assertIsNotNone(arg, "the reader must pass --object-store-prefixes")
        self.assertEqual(arg.group(1), key.group(1))
        return key.group(1)

    def _assert_maintenance_keeps_physical_prefixes(self, rendered: str, replicas: int) -> None:
        physical = ",".join(f"cluster-v3/trajectdb-shard-{i}" for i in range(replicas))
        config = self._rendered_doc(rendered, "ConfigMap", "trajectdb-config")
        self.assertIn(f'  TRAJECTDB_OBJECT_STORE_PREFIXES: "{physical}"\n', config)
        # The compactor and GC read the physical list from the ConfigMap and never override it.
        for kind, name in (("Deployment", "trajectdb-compactor"), ("CronJob", "trajectdb-gc")):
            doc = self._rendered_doc(rendered, kind, name)
            self.assertRegex(doc, r"configMapRef:\n\s+name: trajectdb-config\n")
            self.assertNotIn("TRAJECTDB_OBJECT_STORE_PREFIXES", doc)
            self.assertNotIn("TRAJECTDB_READER_PREFIXES", doc)
            self.assertNotIn("--object-store-prefix", doc)

    def test_reader_mounts_follow_multiraft_groups(self):
        """TRA-196 acceptance 1: with replicasPerShard 2 or 3 over six pods (and one 3-pod group),
        every reader mount for logical shard S is the prefix of a pod the coordinator lists in
        Multi-Raft group S, and the compactor and GC keep every physical pod prefix."""
        for replicas, rps in ((6, 2), (6, 3), (3, 3)):
            with self.subTest(replicas=replicas, replicasPerShard=rps):
                res = self._helm_template(
                    "--set", f"shards.replicas={replicas}",
                    "--set", "multiRaft.enabled=true",
                    "--set", f"multiRaft.replicasPerShard={rps}",
                    "--set", "readers.enabled=true",
                    "--set", "raft.enabled=false",
                )
                self.assertEqual(res.returncode, 0, res.stderr)
                coordinator = self._rendered_doc(res.stdout, "Deployment", "trajectdb-coordinator")
                spec = re.search(r'- name: TRAJECTDB_MULTI_RAFT_SHARDS\n\s+value: "([^"]*)"', coordinator)
                self.assertIsNotNone(spec, "multiRaft.enabled=true must render TRAJECTDB_MULTI_RAFT_SHARDS")
                groups = {}
                for entry in spec.group(1).split(","):
                    sid, members = entry.split("=", 1)
                    groups[int(sid)] = {int(p) for p in re.findall(r"//trajectdb-shard-(\d+)\.", members)}
                self.assertEqual(
                    groups,
                    {s: set(range(s * rps, (s + 1) * rps)) for s in range(replicas // rps)},
                )

                mounts = {}
                for entry in self._reader_prefix_list(res.stdout).split(","):
                    sid, prefix = entry.split("=", 1)
                    pod = re.fullmatch(r"cluster-v3/trajectdb-shard-(\d+)", prefix)
                    self.assertIsNotNone(pod, f"unexpected reader mount {entry!r}")
                    mounts.setdefault(int(sid), set()).add(int(pod.group(1)))
                self.assertEqual(mounts, groups, "each reader mount must belong to its Multi-Raft group")
                self._assert_maintenance_keeps_physical_prefixes(res.stdout, replicas)

    def test_reader_mounts_stay_positional_without_multiraft(self):
        """TRA-196 positive control: without Multi-Raft the reader mounts the physical pod
        prefixes in pod order, with no logical IDs."""
        res = self._helm_template("--set", "shards.replicas=2", "--set", "readers.enabled=true")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(
            self._reader_prefix_list(res.stdout),
            "cluster-v3/trajectdb-shard-0,cluster-v3/trajectdb-shard-1",
        )
        self.assertNotIn("TRAJECTDB_MULTI_RAFT_SHARDS", res.stdout)
        self._assert_maintenance_keeps_physical_prefixes(res.stdout, 2)

    def test_fresh_install_can_opt_into_ordered_ready(self):
        res = self._helm_template(
            "--set", "multiRaft.enabled=true",
            "--set", "shards.podManagementPolicy=OrderedReady",
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("podManagementPolicy: OrderedReady", res.stdout)

    def test_invalid_pod_management_policy_fails(self):
        res = self._helm_template("--set", "shards.podManagementPolicy=Invalid")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("shards.podManagementPolicy", res.stderr)

    def test_multiraft_tls_fail_guards_reject_shared_or_empty_secrets(self):
        cases = [
            (["--set", "multiRaft.enabled=true", "--set", "meshTls.perPodCerts=false"], "perPodCerts=true"),
            (["--set", "multiRaft.enabled=true", "--set", "meshTls.coordinatorSecret="], "coordinatorSecret"),
            (["--set", "multiRaft.enabled=true", "--set", "meshTls.coordinatorSecret=trajectdb-mesh-tls"], "coordinatorSecret"),
            (["--set", "multiRaft.enabled=true", "--set", "meshTls.readersSecret="], "readersSecret"),
            (["--set", "multiRaft.enabled=true", "--set", "meshTls.readersSecret=trajectdb-mesh-tls"], "readersSecret"),
            (["--set", "multiRaft.enabled=true", "--set", "meshTls.backupVerifySecret="], "backupVerifySecret"),
            (["--set", "multiRaft.enabled=true", "--set", "meshTls.backupVerifySecret=trajectdb-mesh-tls"], "backupVerifySecret"),
        ]
        for args, expected in cases:
            with self.subTest(args=args):
                res = self._helm_template(*args)
                self.assertNotEqual(res.returncode, 0, f"Expected failure for {args}")
                self.assertIn(expected, res.stderr)

    def test_multiraft_peer_auth_is_never_rendered_off_by_default(self):
        """With TLS on, the Multi-Raft shards get mutual TLS and no workload gets the insecure
        bind opt-out. With TLS off, Multi-Raft refuses to render unless the operator explicitly
        sets allowInsecureBind=true, and then the shard pods carry the opt-out (and the server
        reports peer_auth=none with a startup warning)."""
        res = self._helm_template("--set", "tls.enabled=true", "--set", "multiRaft.enabled=true")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertNotIn("--allow-insecure-bind", res.stdout)
        self.assertNotIn("TRAJECTDB_ALLOW_INSECURE_BIND", res.stdout)
        shard = self._shard_statefulset(res.stdout)
        self.assertIn("- --tls-client-ca", shard)
        self.assertIn("TRAJECTDB_MULTI_RAFT_BIND", shard)

        res = self._helm_template("--set", "tls.enabled=false", "--set", "multiRaft.enabled=true")
        self.assertNotEqual(res.returncode, 0, "Multi-Raft without TLS or allowInsecureBind must not render")
        self.assertIn("allowInsecureBind", res.stderr)

        res = self._helm_template(
            "--set", "tls.enabled=false",
            "--set", "multiRaft.enabled=true",
            "--set", "allowInsecureBind=true",
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("- --allow-insecure-bind", self._shard_statefulset(res.stdout))

    def test_csi_opt_in_renders_cert_manager_csi_volume(self):
        res = self._helm_template(
            "--set", "multiRaft.enabled=true",
            "--set", "meshTls.csi.enabled=true",
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("csi.cert-manager.io", res.stdout)
        docs = res.stdout.split("\n---\n")
        shard = [d for d in docs if "kind: StatefulSet" in d and re.search(r"(?m)^  name: \S+-shard$", d)]
        self.assertEqual(len(shard), 1)
        s = shard[0]
        self.assertIn("csi.cert-manager.io", s)
        self.assertRegex(s, r"- --tls-cert\n\s+- /etc/trajectdb/mesh-tls/tls\.crt\n")
        self.assertRegex(s, r"- --tls-key\n\s+- /etc/trajectdb/mesh-tls/tls\.key\n")
        self.assertRegex(s, r'- name: TRAJECTDB_MULTI_RAFT_CLIENT_CERT\n\s+value: "/etc/trajectdb/mesh-tls/tls\.crt"')
        self.assertNotIn("$(POD_NAME).crt", s)
        self.assertNotIn("$(POD_NAME).key", s)
        # Every shard cert path switch (shards.yaml $shardCert/$shardKey/$preStopCert/$preStopKey)
        # must follow the CSI volume, which holds only tls.crt/tls.key. The coordinator renders
        # tls.crt in every TLS mode, so these checks are scoped to the shard StatefulSet.
        self.assertIn('driver: "csi.cert-manager.io"', s)
        self.assertRegex(s, r'- name: TRAJECTDB_MULTI_RAFT_CLIENT_KEY\n\s+value: "/etc/trajectdb/mesh-tls/tls\.key"')
        self.assertIn("--client-cert /etc/trajectdb/mesh-tls/tls.crt", s)
        self.assertIn("--client-key /etc/trajectdb/mesh-tls/tls.key", s)
        for per_pod_path in ("${POD_NAME}.crt", "${POD_NAME}.key"):
            self.assertNotIn(per_pod_path, s)

    def _coordinator_deployment(self, rendered: str) -> str:
        docs = [
            d for d in re.split(r"(?m)^---$", rendered)
            if re.search(r"(?m)^kind: Deployment$", d) and re.search(r"(?m)^  name: trajectdb-coordinator$", d)
        ]
        self.assertEqual(len(docs), 1, "expected exactly one coordinator Deployment")
        return docs[0]

    def test_coordinator_without_raft_refuses_rebalance_without_state_dir(self):
        """TRA-66: without Raft and without a state-dir claim, the coordinator gets
        TRAJECTDB_REBALANCE_REQUIRE_STATE_DIR (so it refuses live rebalance) and no --state-dir."""
        res = self._helm_template("--set", "raft.enabled=false")
        self.assertEqual(res.returncode, 0, res.stderr)
        coord = self._coordinator_deployment(res.stdout)
        self.assertRegex(coord, r'- name: TRAJECTDB_REBALANCE_REQUIRE_STATE_DIR\n\s+value: "true"')
        self.assertNotRegex(coord, r"(?m)^\s+- --state-dir$")
        self.assertNotRegex(coord, r"(?m)^\s+- --raft-endpoints$")
        self.assertNotRegex(coord, r"(?m)^\s+- name: coordinator-state$")
        self.assertNotIn("persistentVolumeClaim", coord)
        self.assertNotRegex(coord, r"(?m)^  strategy:")

    def test_coordinator_without_raft_with_state_dir_claim_mounts_pvc_and_recreates(self):
        """TRA-66: coordinator.stateDir.existingClaim (without Raft) passes --state-dir on the
        mounted claim and switches the Deployment to Recreate, because a ReadWriteOnce claim
        cannot attach to a surge pod."""
        res = self._helm_template(
            "--set", "raft.enabled=false",
            "--set", "coordinator.stateDir.existingClaim=coord-state-pvc",
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        coord = self._coordinator_deployment(res.stdout)
        self.assertRegex(coord, r'- name: TRAJECTDB_REBALANCE_REQUIRE_STATE_DIR\n\s+value: "true"')
        self.assertRegex(coord, r"- --state-dir\n\s+- /var/lib/trajectdb/coordinator-state\n")
        self.assertRegex(coord, r"- name: coordinator-state\n\s+mountPath: /var/lib/trajectdb/coordinator-state\n")
        self.assertRegex(
            coord,
            r'- name: coordinator-state\n\s+persistentVolumeClaim:\n\s+claimName: "coord-state-pvc"',
        )
        self.assertRegex(coord, r"(?m)^  strategy:\n    type: Recreate$")
        self.assertNotRegex(coord, r"(?m)^\s+- --raft-endpoints$")

    def test_coordinator_with_raft_ignores_state_dir_claim(self):
        """TRA-66: with Raft (the default) rebalance state lives in the Raft catalog, so the
        coordinator gets neither the state-dir requirement, --state-dir, the claim nor Recreate."""
        res = self._helm_template("--set", "coordinator.stateDir.existingClaim=coord-state-pvc")
        self.assertEqual(res.returncode, 0, res.stderr)
        coord = self._coordinator_deployment(res.stdout)
        self.assertRegex(coord, r"(?m)^\s+- --raft-endpoints$")
        self.assertNotIn("TRAJECTDB_REBALANCE_REQUIRE_STATE_DIR", coord)
        self.assertNotRegex(coord, r"(?m)^\s+- --state-dir$")
        self.assertNotRegex(coord, r"(?m)^\s+- name: coordinator-state$")
        self.assertNotIn("coord-state-pvc", coord)
        self.assertNotRegex(coord, r"(?m)^  strategy:")

    def test_s3_endpoint_follows_region_unless_set(self):
        """TRA-372 acceptance 1, 2 and 4: with only objectStore.uri and objectStore.region set, no
        TRAJECTDB_S3_ENDPOINT is rendered, so the binary derives https://s3.<region>.amazonaws.com
        from the region. Explicit endpoints (custom host, MinIO, AKS gateway) render verbatim."""
        eu_bucket = ("--set", "objectStore.uri=s3://my-eu-bucket", "--set", "objectStore.region=eu-west-1")
        eks = str(CHART_DIR / "values" / "values-aws-eks.yaml")
        for label, extra in (("base", ()), ("aws-eks", ("-f", eks))):
            with self.subTest(values=label):
                res = self._helm_template(*extra, *eu_bucket)
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertNotIn("TRAJECTDB_S3_ENDPOINT", res.stdout)
                config = self._rendered_doc(res.stdout, "ConfigMap", "trajectdb-config")
                self.assertIn('  TRAJECTDB_S3_REGION: "eu-west-1"\n', config)

        explicit = (
            (
                "custom",
                ("--set", "objectStore.endpoint=https://minio.example.internal:9000",
                 "--set", "objectStore.region=eu-west-1"),
                "https://minio.example.internal:9000",
                "eu-west-1",
            ),
            (
                "baremetal-minio",
                ("-f", str(CHART_DIR / "values" / "values-baremetal-minio.yaml")),
                "https://minio.storage.svc.cluster.local:9000",
                "us-east-1",
            ),
            (
                "azure-aks",
                ("-f", str(CHART_DIR / "values" / "values-azure-aks.yaml")),
                "https://s3-gateway.trajectdb.svc.cluster.local:9000",
                "eastus",
            ),
        )
        for label, extra, endpoint, region in explicit:
            with self.subTest(values=label):
                res = self._helm_template(*extra)
                self.assertEqual(res.returncode, 0, res.stderr)
                config = self._rendered_doc(res.stdout, "ConfigMap", "trajectdb-config")
                self.assertIn(f'  TRAJECTDB_S3_ENDPOINT: "{endpoint}"\n', config)
                self.assertIn(f'  TRAJECTDB_S3_REGION: "{region}"\n', config)

        # Positive control 4c: the default render still resolves to us-east-1 through the region.
        res = self._helm_template()
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertNotIn("TRAJECTDB_S3_ENDPOINT", res.stdout)
        config = self._rendered_doc(res.stdout, "ConfigMap", "trajectdb-config")
        self.assertIn('  TRAJECTDB_S3_REGION: "us-east-1"\n', config)

    def test_readers_keep_audit_ledger_on_per_pod_volumes(self):
        """Each reader pod passes --data /data on its own claim, so its audit ledger survives a
        restart, and claims of deleted or scaled-in pods are retained."""
        res = self._helm_template("--set", "readers.enabled=true", "--set", "readers.hpa.enabled=true")
        self.assertEqual(res.returncode, 0, res.stderr)
        readers = self._rendered_doc(res.stdout, "StatefulSet", "trajectdb-readers")
        self.assertRegex(readers, r"(?m)^  serviceName: trajectdb-readers$")
        self.assertRegex(readers, r"- --data\n\s+- /data\n")
        self.assertNotIn("--audit-ephemeral", readers)
        self.assertRegex(readers, r"- name: data\n\s+mountPath: /data\n")
        self.assertRegex(readers, r"(?m)^  volumeClaimTemplates:\n    - metadata:\n        name: data$")
        self.assertRegex(readers, r"whenDeleted: Retain\n\s+whenScaled: Retain\n")
        self.assertIn('storage: "10Gi"', readers)
        # The headless Service still selects the reader pods.
        service = self._rendered_doc(res.stdout, "Service", "trajectdb-readers")
        self.assertRegex(service, r"(?m)^  clusterIP: None$")
        self.assertRegex(service, r"(?m)^    app: trajectdb-readers$")
        # The HPA scales the StatefulSet.
        hpa = self._rendered_doc(res.stdout, "HorizontalPodAutoscaler", "trajectdb-readers-hpa")
        self.assertRegex(hpa, r"kind: StatefulSet\n\s+name: trajectdb-readers\n")
        self.assertEqual(
            [d for d in re.split(r"(?m)^---$", res.stdout)
             if re.search(r"(?m)^kind: Deployment$", d) and re.search(r"(?m)^  name: trajectdb-readers$", d)],
            [],
            "readers must no longer render as a Deployment",
        )

    def test_reader_without_persistence_requires_explicit_ephemeral_audit(self):
        res = self._helm_template("--set", "readers.enabled=true", "--set", "readers.persistence.enabled=false")
        self.assertNotEqual(res.returncode, 0, res.stdout)
        self.assertIn("readers.auditEphemeral=true", res.stderr)

        res = self._helm_template(
            "--set", "readers.enabled=true",
            "--set", "readers.persistence.enabled=false",
            "--set", "readers.auditEphemeral=true",
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        readers = self._rendered_doc(res.stdout, "StatefulSet", "trajectdb-readers")
        self.assertIn("- --audit-ephemeral", readers)
        self.assertNotIn("volumeClaimTemplates", readers)
        self.assertNotRegex(readers, r"- --data\n")

    def test_reader_hpa_target_name_and_deprecated_alias(self):
        """readers.hpa.targetName names the StatefulSet; the earlier targetDeploymentName is read
        only when targetName is empty."""
        base = ("--set", "readers.enabled=true", "--set", "readers.hpa.enabled=true")
        for extra, expected in (
            (("--set", "readers.hpa.targetName=custom-readers"), "custom-readers"),
            (("--set", "readers.hpa.targetDeploymentName=legacy-readers"), "legacy-readers"),
            (("--set", "readers.hpa.targetName=custom-readers",
              "--set", "readers.hpa.targetDeploymentName=legacy-readers"), "custom-readers"),
        ):
            with self.subTest(extra=extra):
                res = self._helm_template(*base, *extra)
                self.assertEqual(res.returncode, 0, res.stderr)
                hpa = self._rendered_doc(res.stdout, "HorizontalPodAutoscaler", "trajectdb-readers-hpa")
                self.assertRegex(hpa, rf"kind: StatefulSet\n\s+name: {expected}\n")

    def test_reader_upgrade_from_deployment_keeps_service_and_selectors(self):
        """Earlier charts rendered readers as a Deployment with the selector `app: <release>-readers`
        behind the same headless Service. `helm upgrade` creates the StatefulSet and then deletes
        the Deployment, so the Service, PDB and NetworkPolicy must keep selecting both sets of
        pods by that one label, and the coordinator must keep the same reader address."""
        res = self._helm_template("--set", "readers.enabled=true", "--set", "readers.hpa.enabled=true")
        self.assertEqual(res.returncode, 0, res.stderr)
        out = res.stdout

        # The Service keeps the name, the headless shape, the selector and the ports it had.
        service = self._rendered_doc(out, "Service", "trajectdb-readers")
        self.assertRegex(service, r"(?m)^  clusterIP: None$")
        self.assertRegex(service, r"(?m)^  selector:\n    app: trajectdb-readers$")
        self.assertRegex(service, r"- name: https\n\s+port: 4318\n\s+targetPort: 4318\n")
        self.assertRegex(service, r"- name: health\n\s+port: 8081\n\s+targetPort: 8081\n")

        # The StatefulSet selects by exactly the label the Deployment used, and its pods carry it.
        readers = self._rendered_doc(out, "StatefulSet", "trajectdb-readers")
        self.assertRegex(
            readers,
            r"(?m)^  selector:\n    matchLabels:\n      app: trajectdb-readers\n  template:$",
        )
        self.assertRegex(
            readers,
            r"(?m)^  template:\n    metadata:\n      labels:\n(?:        .*\n)*?        app: trajectdb-readers$",
        )

        # The PDB and the NetworkPolicy select the same pods.
        pdb = self._rendered_doc(out, "PodDisruptionBudget", "trajectdb-readers-pdb")
        self.assertRegex(pdb, r"(?m)^  selector:\n    matchLabels:\n      app: trajectdb-readers$")
        netpol = self._rendered_doc(out, "NetworkPolicy", "trajectdb-readers-netpol")
        self.assertRegex(netpol, r"(?m)^  podSelector:\n    matchLabels:\n      app: trajectdb-readers$")

        # The coordinator still reaches readers through the Service name.
        self.assertIn("trajectdb-readers.default.svc.cluster.local:4318", out)

        # No reader Deployment is rendered, so the upgrade removes the old one.
        self.assertEqual(
            [d for d in re.split(r"(?m)^---$", out)
             if re.search(r"(?m)^kind: Deployment$", d) and re.search(r"(?m)^  name: trajectdb-readers$", d)],
            [],
        )


class TestReaderUpgradeNote(unittest.TestCase):
    """The operator docs explain the move from a reader Deployment to a StatefulSet."""

    def test_upgrade_note_names_the_deployment_removal(self):
        doc = (REPO_ROOT / "docs" / "operations" / "enterprise-security.md").read_text(encoding="utf-8")
        self.assertIn(
            "Upgrading from a chart that rendered readers as a Deployment removes that Deployment "
            "and creates the StatefulSet",
            doc,
        )
        self.assertIn("the reader Service keeps its name", doc)


if __name__ == "__main__":
    unittest.main()
