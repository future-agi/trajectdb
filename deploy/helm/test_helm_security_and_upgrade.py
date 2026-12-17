#!/usr/bin/env python3
"""Unit tests for TrajectDB Helm chart Mesh-TLS security defaults, Multi-Raft guards, and upgrade safety."""

import glob
import os
import re
import shutil
import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
CHART_DIR = REPO_ROOT / "deploy" / "helm" / "trajectdb"
VALUES_FILE = CHART_DIR / "values.yaml"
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


@unittest.skipUnless(shutil.which("helm"), "helm CLI not installed")
class TestHelmRenderSecurityAndUpgrade(unittest.TestCase):
    """Live helm lint & template assertions for Mesh-TLS isolation and StatefulSet upgrade safety."""

    def _helm_template(self, *extra_args: str) -> subprocess.CompletedProcess:
        cmd = ["helm", "template", "trajectdb", str(CHART_DIR), *extra_args]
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
        readers = self._rendered_doc(rendered, "Deployment", "trajectdb-readers")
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


if __name__ == "__main__":
    unittest.main()
