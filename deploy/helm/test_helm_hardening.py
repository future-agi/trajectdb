#!/usr/bin/env python3
"""Unit regression tests for Helm chart, Kubernetes manifest, and Grafana provisioning hardening.

CI runs every deploy/helm/test_*.py in the container-and-k8s job where the helm CLI is installed.
"""

from __future__ import annotations

import http.server
import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import unittest
import urllib.parse
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
CHART_DIR = REPO_ROOT / "deploy" / "helm" / "trajectdb"
VALUES_FILE = CHART_DIR / "values.yaml"
V1_12_0_VALUES_FILE = REPO_ROOT / "deploy" / "helm" / "fixtures" / "v1.12.0-values.yaml"
RAW_COORD = REPO_ROOT / "deploy" / "kubernetes" / "coordinator-deployment.yaml"
RAW_README = REPO_ROOT / "deploy" / "kubernetes" / "README.md"
INSTALL_DOC = REPO_ROOT / "docs" / "getting-started" / "installation.md"
UPGRADES_DOC = REPO_ROOT / "docs" / "operations" / "upgrades.md"
MONITORING_DOC = REPO_ROOT / "docs" / "operations" / "monitoring-and-alerts.md"
BACKUP_ALERT_DOC = REPO_ROOT / "docs" / "operations" / "alerts" / "backup-verify-failed.md"
GRAFANA_PGWIRE = (
    REPO_ROOT / "deploy" / "grafana" / "provisioning" / "datasources" / "trajectdb-pgwire.yaml"
)
GRAFANA_DASHBOARDS = (
    REPO_ROOT / "deploy" / "grafana" / "provisioning" / "dashboards" / "trajectdb.yaml"
)


class _MockK8sApiServer:
    """Minimal in-process Kubernetes API server for testing Helm `lookup` end-to-end."""

    def __init__(self, objects: dict[str, dict]):
        self.objects = dict(objects)
        self.seen_paths: list[str] = []
        self._server: http.server.ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._tmpdir: tempfile.TemporaryDirectory | None = None
        self.kubeconfig_path: Path | None = None

    def __enter__(self) -> "_MockK8sApiServer":
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                path = urllib.parse.urlsplit(self.path).path
                parent.seen_paths.append(path)
                if path == "/api":
                    body = {"kind": "APIVersions", "versions": ["v1"]}
                elif path == "/api/v1":
                    body = {
                        "kind": "APIResourceList",
                        "groupVersion": "v1",
                        "resources": [
                            {"name": "secrets", "singularName": "", "namespaced": True, "kind": "Secret", "verbs": ["get", "list"]},
                            {"name": "serviceaccounts", "singularName": "", "namespaced": True, "kind": "ServiceAccount", "verbs": ["get", "list"]},
                            {"name": "configmaps", "singularName": "", "namespaced": True, "kind": "ConfigMap", "verbs": ["get", "list"]},
                            {"name": "services", "singularName": "", "namespaced": True, "kind": "Service", "verbs": ["get", "list"]},
                        ],
                    }
                elif path == "/apis":
                    body = {
                        "kind": "APIGroupList",
                        "apiVersion": "v1",
                        "groups": [
                            {"name": "apps", "versions": [{"groupVersion": "apps/v1", "version": "v1"}], "preferredVersion": {"groupVersion": "apps/v1", "version": "v1"}},
                            {"name": "autoscaling", "versions": [{"groupVersion": "autoscaling/v2", "version": "v2"}], "preferredVersion": {"groupVersion": "autoscaling/v2", "version": "v2"}},
                            {"name": "batch", "versions": [{"groupVersion": "batch/v1", "version": "v1"}], "preferredVersion": {"groupVersion": "batch/v1", "version": "v1"}},
                            {"name": "networking.k8s.io", "versions": [{"groupVersion": "networking.k8s.io/v1", "version": "v1"}], "preferredVersion": {"groupVersion": "networking.k8s.io/v1", "version": "v1"}},
                            {"name": "policy", "versions": [{"groupVersion": "policy/v1", "version": "v1"}], "preferredVersion": {"groupVersion": "policy/v1", "version": "v1"}},
                        ],
                    }
                elif path == "/apis/apps/v1":
                    body = {
                        "kind": "APIResourceList",
                        "apiVersion": "v1",
                        "groupVersion": "apps/v1",
                        "resources": [
                            {"name": "deployments", "singularName": "", "namespaced": True, "kind": "Deployment", "verbs": ["get", "list"]},
                            {"name": "statefulsets", "singularName": "", "namespaced": True, "kind": "StatefulSet", "verbs": ["get", "list"]},
                        ],
                    }
                elif path == "/apis/autoscaling/v2":
                    body = {
                        "kind": "APIResourceList",
                        "apiVersion": "v1",
                        "groupVersion": "autoscaling/v2",
                        "resources": [
                            {"name": "horizontalpodautoscalers", "singularName": "", "namespaced": True, "kind": "HorizontalPodAutoscaler", "verbs": ["get", "list"]},
                        ],
                    }
                elif path == "/apis/batch/v1":
                    body = {
                        "kind": "APIResourceList",
                        "apiVersion": "v1",
                        "groupVersion": "batch/v1",
                        "resources": [
                            {"name": "cronjobs", "singularName": "", "namespaced": True, "kind": "CronJob", "verbs": ["get", "list"]},
                        ],
                    }
                elif path == "/apis/networking.k8s.io/v1":
                    body = {
                        "kind": "APIResourceList",
                        "apiVersion": "v1",
                        "groupVersion": "networking.k8s.io/v1",
                        "resources": [
                            {"name": "networkpolicies", "singularName": "", "namespaced": True, "kind": "NetworkPolicy", "verbs": ["get", "list"]},
                        ],
                    }
                elif path == "/apis/policy/v1":
                    body = {
                        "kind": "APIResourceList",
                        "apiVersion": "v1",
                        "groupVersion": "policy/v1",
                        "resources": [
                            {"name": "poddisruptionbudgets", "singularName": "", "namespaced": True, "kind": "PodDisruptionBudget", "verbs": ["get", "list"]},
                        ],
                    }
                elif path == "/version":
                    body = {"major": "1", "minor": "30", "gitVersion": "v1.30.0"}
                elif path in parent.objects:
                    body = parent.objects[path]
                else:
                    raw = json.dumps(
                        {
                            "kind": "Status",
                            "apiVersion": "v1",
                            "status": "Failure",
                            "reason": "NotFound",
                            "code": 404,
                        }
                    ).encode("utf-8")
                    self.send_response(404)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return

                raw = json.dumps(body).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *_args):
                pass

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

        self._tmpdir = tempfile.TemporaryDirectory()
        self.kubeconfig_path = Path(self._tmpdir.name) / "kubeconfig.yaml"
        self.kubeconfig_path.write_text(
            yaml.safe_dump(
                {
                    "apiVersion": "v1",
                    "kind": "Config",
                    "clusters": [
                        {
                            "name": "mock",
                            "cluster": {"server": f"http://127.0.0.1:{port}"},
                        }
                    ],
                    "contexts": [
                        {
                            "name": "mock",
                            "context": {"cluster": "mock", "user": "mock"},
                        }
                    ],
                    "current-context": "mock",
                    "users": [{"name": "mock", "user": {"token": "mock-token"}}],
                }
            ),
            encoding="utf-8",
        )
        return self

    def __exit__(self, *_exc):
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._tmpdir is not None:
            self._tmpdir.cleanup()


class TestHelmAndKubernetesHardeningStatic(unittest.TestCase):
    """Static checks that run even when helm CLI is unavailable."""

    def test_raw_coordinator_manifest_omits_static_replicas_and_documents_upgrade_step(self):
        text = RAW_COORD.read_text(encoding="utf-8")
        docs = [d for d in yaml.safe_load_all(text) if isinstance(d, dict)]
        coord = next(d for d in docs if d.get("kind") == "Deployment")
        hpa = next(d for d in docs if d.get("kind") == "HorizontalPodAutoscaler")
        self.assertNotIn("replicas", coord["spec"])
        self.assertEqual(hpa["spec"]["scaleTargetRef"]["name"], coord["metadata"]["name"])
        self.assertIn("edit-last-applied", text)
        self.assertNotIn("--server-side", text)

        readme = RAW_README.read_text(encoding="utf-8")
        self.assertIn("edit-last-applied", readme)
        self.assertNotIn("--server-side", readme)

        upgrades = UPGRADES_DOC.read_text(encoding="utf-8")
        self.assertIn("edit-last-applied", upgrades)
        self.assertNotIn("--server-side", upgrades)
        self.assertIn("--set raft.minAvailable=", upgrades)

    def test_values_document_stateless_ephemeral_opt_in_and_pdb_defaults(self):
        values_text = VALUES_FILE.read_text(encoding="utf-8")
        parsed = yaml.safe_load(values_text)
        self.assertIs(parsed["statelessS3"]["ephemeralData"], False)
        self.assertEqual(parsed["raft"]["minAvailable"], "")
        self.assertIn("cascade=orphan", values_text)
        self.assertIn("fixed after install in both directions", values_text)
        self.assertIn("siem_audit.jsonl", values_text)
        self.assertIn(".cdc_seq_hwm", values_text)
        self.assertIn("maxUnavailable: 1", values_text)
        self.assertIn("raft.replicas >= 3", values_text)
        self.assertEqual(
            values_text.count("tools that render without a cluster should ignore spec.replicas"),
            2,
        )
        self.assertIn("set pdb.shards.maxUnavailable or pdb.shards.minAvailable", values_text)

    def test_backup_verify_alert_docs_match_latest_finished_job_rule(self):
        required_series = (
            "kube_job_status_failed",
            "kube_job_status_succeeded",
            "kube_job_status_active",
            "kube_job_status_start_time",
        )
        for path in (MONITORING_DOC, BACKUP_ALERT_DOC):
            text = path.read_text(encoding="utf-8")
            self.assertIn("0m", text)
            self.assertIn("latest finished", text.lower())
            for series in required_series:
                self.assertIn(series, text, f"{path.name} missing required series {series}")

    def test_installation_doc_does_not_claim_stateless_shard_hpa_without_pvc(self):
        doc = INSTALL_DOC.read_text(encoding="utf-8")
        self.assertNotIn("For horizontal pod autoscaling without a persistent volume", doc)
        self.assertIn("statelessS3.ephemeralData=true", doc)

    def test_grafana_provisioning_uses_no_shell_fallback_syntax(self):
        for path in (GRAFANA_PGWIRE, GRAFANA_DASHBOARDS):
            text = path.read_text(encoding="utf-8")
            self.assertNotRegex(
                text,
                r"(?m)^\s*[^#\n]*\$\{[^}]*:-",
                f"{path.name} uses unsupported Grafana shell-default interpolation",
            )
            docs = list(yaml.safe_load_all(text))
            self.assertTrue(docs)

    def test_templates_use_shared_hpa_and_raft_pdb_helpers(self):
        helpers = (CHART_DIR / "templates" / "_helpers.tpl").read_text(encoding="utf-8")
        coord = (CHART_DIR / "templates" / "coordinator.yaml").read_text(encoding="utf-8")
        readers = (CHART_DIR / "templates" / "readers-deployment.yaml").read_text(encoding="utf-8")
        pdb = (CHART_DIR / "templates" / "pdb.yaml").read_text(encoding="utf-8")
        raft = (CHART_DIR / "templates" / "raft.yaml").read_text(encoding="utf-8")

        self.assertIn('define "trajectdb.hpaReplicas"', helpers)
        self.assertIn('lookup "apps/v1"', helpers)
        self.assertIn('define "trajectdb.raftPdbMinAvailable"', helpers)
        self.assertIn('include "trajectdb.hpaReplicas"', coord)
        self.assertIn('include "trajectdb.hpaReplicas"', readers)
        self.assertIn('include "trajectdb.raftPdbMinAvailable"', pdb)
        self.assertIn('include "trajectdb.raftPdbMinAvailable"', raft)


@unittest.skipUnless(shutil.which("helm"), "helm CLI not installed")
class TestHelmHardeningRender(unittest.TestCase):
    """Live helm template and mock-apiserver lookup verification."""

    def _run_helm(
        self, *extra_args: str, chart_path: Path = CHART_DIR, check: bool = True
    ) -> subprocess.CompletedProcess:
        cmd = ["helm", "template", "tdb", str(chart_path), *extra_args]
        res = subprocess.run(cmd, capture_output=True, text=True, cwd=str(REPO_ROOT))
        if check and res.returncode != 0:
            self.fail(f"helm template failed ({res.returncode}):\n{res.stdout}\n{res.stderr}")
        return res

    def _render_docs(self, *extra_args: str, chart_path: Path = CHART_DIR) -> list[dict]:
        res = self._run_helm(*extra_args, chart_path=chart_path, check=True)
        return [doc for doc in yaml.safe_load_all(res.stdout) if isinstance(doc, dict)]

    def _find_doc(self, docs: list[dict], kind: str, name_suffix: str) -> dict:
        matches = [
            d
            for d in docs
            if d.get("kind") == kind and d.get("metadata", {}).get("name", "").endswith(name_suffix)
        ]
        self.assertEqual(len(matches), 1, f"expected 1 {kind} ending with {name_suffix}, got {len(matches)}")
        return matches[0]

    def test_hpa_enabled_falls_back_to_min_replicas_offline_and_static_when_disabled(self):
        docs_hpa = self._render_docs(
            "--set", "coordinator.hpa.enabled=true",
            "--set", "coordinator.replicas=2",
            "--set", "coordinator.hpa.minReplicas=4",
            "--set", "readers.enabled=true",
            "--set", "readers.hpa.enabled=true",
            "--set", "readers.replicas=2",
            "--set", "readers.hpa.minReplicas=5",
        )
        coord = self._find_doc(docs_hpa, "Deployment", "-coordinator")
        readers = self._find_doc(docs_hpa, "StatefulSet", "-readers")
        self.assertEqual(coord["spec"]["replicas"], 4)
        self.assertEqual(readers["spec"]["replicas"], 5)

        # Offline renders without a cluster use max(minReplicas, replicas) so higher configured
        # start counts (e.g. replicas=10 with minReplicas=2) are not shrunk to minReplicas.
        docs_hpa_higher_replicas = self._render_docs(
            "--set", "coordinator.hpa.enabled=true",
            "--set", "coordinator.replicas=10",
            "--set", "coordinator.hpa.minReplicas=2",
            "--set", "readers.enabled=true",
            "--set", "readers.hpa.enabled=true",
            "--set", "readers.replicas=8",
            "--set", "readers.hpa.minReplicas=2",
        )
        coord_higher = self._find_doc(docs_hpa_higher_replicas, "Deployment", "-coordinator")
        readers_higher = self._find_doc(docs_hpa_higher_replicas, "StatefulSet", "-readers")
        self.assertEqual(coord_higher["spec"]["replicas"], 10)
        self.assertEqual(readers_higher["spec"]["replicas"], 8)

        docs_static = self._render_docs(
            "--set", "coordinator.hpa.enabled=false",
            "--set", "coordinator.replicas=6",
            "--set", "coordinator.hpa.minReplicas=2",
            "--set", "readers.enabled=true",
            "--set", "readers.hpa.enabled=false",
            "--set", "readers.replicas=3",
            "--set", "readers.hpa.minReplicas=5",
        )
        coord_static = self._find_doc(docs_static, "Deployment", "-coordinator")
        readers_static = self._find_doc(docs_static, "StatefulSet", "-readers")
        self.assertEqual(coord_static["spec"]["replicas"], 6)
        self.assertEqual(readers_static["spec"]["replicas"], 3)

    def test_hpa_lookup_preserves_live_replicas_on_upgrade_and_falls_back_when_absent(self):
        helm_meta = {
            "labels": {"app.kubernetes.io/managed-by": "Helm"},
            "annotations": {
                "meta.helm.sh/release-name": "tdb",
                "meta.helm.sh/release-namespace": "trajectdb",
            },
        }
        live_objects = {
            "/apis/apps/v1/namespaces/trajectdb/deployments/tdb-coordinator": {
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {"name": "tdb-coordinator", "namespace": "trajectdb", **helm_meta},
                "spec": {"replicas": 14},
            },
            "/apis/apps/v1/namespaces/trajectdb/statefulsets/tdb-readers": {
                "apiVersion": "apps/v1",
                "kind": "StatefulSet",
                "metadata": {"name": "tdb-readers", "namespace": "trajectdb", **helm_meta},
                "spec": {"replicas": 7},
            },
        }
        with _MockK8sApiServer(live_objects) as api:
            docs = self._render_docs(
                "--namespace", "trajectdb",
                "--dry-run=server",
                "--disable-openapi-validation",
                "--kubeconfig", str(api.kubeconfig_path),
                "--set", "coordinator.hpa.enabled=true",
                "--set", "coordinator.replicas=2",
                "--set", "coordinator.hpa.minReplicas=3",
                "--set", "readers.enabled=true",
                "--set", "readers.hpa.enabled=true",
                "--set", "readers.replicas=2",
                "--set", "readers.hpa.minReplicas=3",
            )
            coord = self._find_doc(docs, "Deployment", "-coordinator")
            readers = self._find_doc(docs, "StatefulSet", "-readers")
            self.assertEqual(coord["spec"]["replicas"], 14)
            self.assertEqual(readers["spec"]["replicas"], 7)

        # When no live workloads exist (fresh install), lookup returns empty and minReplicas is used.
        with _MockK8sApiServer({}) as api:
            docs_fresh = self._render_docs(
                "--namespace", "trajectdb",
                "--dry-run=server",
                "--disable-openapi-validation",
                "--kubeconfig", str(api.kubeconfig_path),
                "--set", "coordinator.hpa.enabled=true",
                "--set", "coordinator.replicas=2",
                "--set", "coordinator.hpa.minReplicas=4",
                "--set", "readers.enabled=true",
                "--set", "readers.hpa.enabled=true",
                "--set", "readers.replicas=2",
                "--set", "readers.hpa.minReplicas=5",
            )
            coord_fresh = self._find_doc(docs_fresh, "Deployment", "-coordinator")
            readers_fresh = self._find_doc(docs_fresh, "StatefulSet", "-readers")
            self.assertEqual(coord_fresh["spec"]["replicas"], 4)
            self.assertEqual(readers_fresh["spec"]["replicas"], 5)

        # Live 0 replicas must NOT stay at 0 (HPA cannot scale from 0): fall back to max(minReplicas, replicas).
        zero_objects = {
            "/apis/apps/v1/namespaces/trajectdb/deployments/tdb-coordinator": {
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {"name": "tdb-coordinator", "namespace": "trajectdb", **helm_meta},
                "spec": {"replicas": 0},
            },
            "/apis/apps/v1/namespaces/trajectdb/statefulsets/tdb-readers": {
                "apiVersion": "apps/v1",
                "kind": "StatefulSet",
                "metadata": {"name": "tdb-readers", "namespace": "trajectdb", **helm_meta},
                "spec": {"replicas": 0},
            },
        }
        with _MockK8sApiServer(zero_objects) as api:
            docs_zero = self._render_docs(
                "--namespace", "trajectdb",
                "--dry-run=server",
                "--disable-openapi-validation",
                "--kubeconfig", str(api.kubeconfig_path),
                "--set", "coordinator.hpa.enabled=true",
                "--set", "coordinator.replicas=2",
                "--set", "coordinator.hpa.minReplicas=4",
                "--set", "readers.enabled=true",
                "--set", "readers.hpa.enabled=true",
                "--set", "readers.replicas=2",
                "--set", "readers.hpa.minReplicas=3",
            )
            coord_zero = self._find_doc(docs_zero, "Deployment", "-coordinator")
            readers_zero = self._find_doc(docs_zero, "StatefulSet", "-readers")
            self.assertEqual(coord_zero["spec"]["replicas"], 4)
            self.assertEqual(readers_zero["spec"]["replicas"], 3)

            docs_zero_higher = self._render_docs(
                "--namespace", "trajectdb",
                "--dry-run=server",
                "--disable-openapi-validation",
                "--kubeconfig", str(api.kubeconfig_path),
                "--set", "coordinator.hpa.enabled=true",
                "--set", "coordinator.replicas=10",
                "--set", "coordinator.hpa.minReplicas=2",
            )
            coord_zero_higher = self._find_doc(docs_zero_higher, "Deployment", "-coordinator")
            self.assertEqual(coord_zero_higher["spec"]["replicas"], 10)

    def test_stateless_s3_keeps_pvc_by_default_and_requires_explicit_opt_in_for_emptydir(self):
        docs_default = self._render_docs()
        shard_default = self._find_doc(docs_default, "StatefulSet", "-shard")

        docs_stateless = self._render_docs("--set", "statelessS3.enabled=true")
        shard_stateless = self._find_doc(docs_stateless, "StatefulSet", "-shard")

        # Upgrading an existing statelessS3 release must not change immutable StatefulSet fields.
        for field in ("serviceName", "selector", "podManagementPolicy", "volumeClaimTemplates"):
            self.assertEqual(
                shard_stateless["spec"].get(field),
                shard_default["spec"].get(field),
                f"statelessS3.enabled=true changed immutable StatefulSet field spec.{field}",
            )
        vol_names_default = {v["name"] for v in shard_stateless["spec"]["template"]["spec"]["volumes"]}
        self.assertNotIn("data", vol_names_default)

        # Reuse-values upgrade from v1.12.0 (which predates statelessS3.ephemeralData) stays nil-safe and keeps PVC.
        with tempfile.TemporaryDirectory() as td:
            chart_copy = Path(td) / "trajectdb"
            shutil.copytree(CHART_DIR, chart_copy)
            shutil.copyfile(V1_12_0_VALUES_FILE, chart_copy / "values.yaml")
            docs_reuse = self._render_docs(
                "--is-upgrade",
                "--set", "statelessS3.enabled=true",
                chart_path=chart_copy,
            )
            shard_reuse = self._find_doc(docs_reuse, "StatefulSet", "-shard")
            self.assertIn("volumeClaimTemplates", shard_reuse["spec"])

        # Explicit opt-in switches fresh stateless installs to emptyDir with no volumeClaimTemplates.
        docs_ephemeral = self._render_docs(
            "--set", "statelessS3.enabled=true",
            "--set", "statelessS3.ephemeralData=true",
        )
        shard_ephemeral = self._find_doc(docs_ephemeral, "StatefulSet", "-shard")
        self.assertNotIn("volumeClaimTemplates", shard_ephemeral["spec"])
        vols = {v["name"]: v for v in shard_ephemeral["spec"]["template"]["spec"]["volumes"]}
        self.assertIn("data", vols)
        self.assertIn("emptyDir", vols["data"])

        # Non-stateless shards must refuse statelessS3.ephemeralData=true.
        bad = self._run_helm(
            "--set", "statelessS3.enabled=false",
            "--set", "statelessS3.ephemeralData=true",
            check=False,
        )
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("statelessS3.ephemeralData=true requires statelessS3.enabled=true", bad.stderr)

        # Live upgrade of an existing StatefulSet with volumeClaimTemplates refuses in-place switch to emptyDir,
        # while keeping ephemeralData=false succeeds.
        existing_sts = {
            "/apis/apps/v1/namespaces/trajectdb/statefulsets/tdb-shard": {
                "apiVersion": "apps/v1",
                "kind": "StatefulSet",
                "metadata": {"name": "tdb-shard", "namespace": "trajectdb"},
                "spec": {"volumeClaimTemplates": [{"metadata": {"name": "data"}}]},
            }
        }
        with _MockK8sApiServer(existing_sts) as api:
            refused = self._run_helm(
                "--namespace", "trajectdb",
                "--is-upgrade",
                "--dry-run=server",
                "--disable-openapi-validation",
                "--kubeconfig", str(api.kubeconfig_path),
                "--set", "statelessS3.enabled=true",
                "--set", "statelessS3.ephemeralData=true",
                check=False,
            )
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn("--cascade=orphan", refused.stderr)

            kept_pvc = self._render_docs(
                "--namespace", "trajectdb",
                "--is-upgrade",
                "--dry-run=server",
                "--disable-openapi-validation",
                "--kubeconfig", str(api.kubeconfig_path),
                "--set", "statelessS3.enabled=true",
                "--set", "statelessS3.ephemeralData=false",
            )
            self.assertIn("volumeClaimTemplates", self._find_doc(kept_pvc, "StatefulSet", "-shard")["spec"])

        # Live upgrade of an existing emptyDir StatefulSet (no volumeClaimTemplates) refuses switching back
        # to PVC-backed shards in both statelessS3.ephemeralData=false and statelessS3.enabled=false cases,
        # while keeping statelessS3.enabled=true + ephemeralData=true succeeds.
        existing_ephemeral_sts = {
            "/apis/apps/v1/namespaces/trajectdb/statefulsets/tdb-shard": {
                "apiVersion": "apps/v1",
                "kind": "StatefulSet",
                "metadata": {"name": "tdb-shard", "namespace": "trajectdb"},
                "spec": {"serviceName": "tdb-shards"},
            }
        }
        with _MockK8sApiServer(existing_ephemeral_sts) as api:
            refused_back = self._run_helm(
                "--namespace", "trajectdb",
                "--is-upgrade",
                "--dry-run=server",
                "--disable-openapi-validation",
                "--kubeconfig", str(api.kubeconfig_path),
                "--set", "statelessS3.enabled=true",
                "--set", "statelessS3.ephemeralData=false",
                check=False,
            )
            self.assertNotEqual(refused_back.returncode, 0)
            self.assertIn("from emptyDir to volumeClaimTemplates", refused_back.stderr)
            self.assertIn("--cascade=orphan", refused_back.stderr)

            refused_disable = self._run_helm(
                "--namespace", "trajectdb",
                "--is-upgrade",
                "--dry-run=server",
                "--disable-openapi-validation",
                "--kubeconfig", str(api.kubeconfig_path),
                "--set", "statelessS3.enabled=false",
                check=False,
            )
            self.assertNotEqual(refused_disable.returncode, 0)
            self.assertIn("from emptyDir to volumeClaimTemplates", refused_disable.stderr)
            self.assertIn("--cascade=orphan", refused_disable.stderr)

            kept_ephemeral = self._render_docs(
                "--namespace", "trajectdb",
                "--is-upgrade",
                "--dry-run=server",
                "--disable-openapi-validation",
                "--kubeconfig", str(api.kubeconfig_path),
                "--set", "statelessS3.enabled=true",
                "--set", "statelessS3.ephemeralData=true",
            )
            self.assertNotIn(
                "volumeClaimTemplates",
                self._find_doc(kept_ephemeral, "StatefulSet", "-shard")["spec"],
            )

        # After deleting the StatefulSet with --cascade=orphan (no live StatefulSet), switching in either direction succeeds.
        with _MockK8sApiServer({}) as api:
            ok_docs = self._render_docs(
                "--namespace", "trajectdb",
                "--is-upgrade",
                "--dry-run=server",
                "--disable-openapi-validation",
                "--kubeconfig", str(api.kubeconfig_path),
                "--set", "statelessS3.enabled=true",
                "--set", "statelessS3.ephemeralData=true",
            )
            shard_ok = self._find_doc(ok_docs, "StatefulSet", "-shard")
            self.assertNotIn("volumeClaimTemplates", shard_ok["spec"])

            ok_pvc_docs = self._render_docs(
                "--namespace", "trajectdb",
                "--is-upgrade",
                "--dry-run=server",
                "--disable-openapi-validation",
                "--kubeconfig", str(api.kubeconfig_path),
                "--set", "statelessS3.enabled=true",
                "--set", "statelessS3.ephemeralData=false",
            )
            shard_ok_pvc = self._find_doc(ok_pvc_docs, "StatefulSet", "-shard")
            self.assertIn("volumeClaimTemplates", shard_ok_pvc["spec"])

    def test_multiraft_shard_pdb_defaults_and_user_overrides(self):
        # Documented 6-pod Multi-Raft install defaults to maxUnavailable: 1.
        docs = self._render_docs(
            "--set", "shards.replicas=6",
            "--set", "multiRaft.enabled=true",
            "--set", "multiRaft.replicasPerShard=3",
        )
        shard_pdb = self._find_doc(docs, "PodDisruptionBudget", "-shard-pdb")
        self.assertEqual(shard_pdb["spec"].get("maxUnavailable"), 1)
        self.assertNotIn("minAvailable", shard_pdb["spec"])

        # Cloud overlay that sets shards.minAvailable=4 still gets maxUnavailable: 1 when Multi-Raft is enabled.
        eks_overlay = CHART_DIR / "values" / "values-aws-eks.yaml"
        docs_eks = self._render_docs(
            "-f", str(eks_overlay),
            "--set", "multiRaft.enabled=true",
        )
        shard_pdb_eks = self._find_doc(docs_eks, "PodDisruptionBudget", "-shard-pdb")
        self.assertEqual(shard_pdb_eks["spec"].get("maxUnavailable"), 1)
        self.assertNotIn("minAvailable", shard_pdb_eks["spec"])

        # Explicit pdb.shards overrides always win even with Multi-Raft enabled.
        docs_override_min = self._render_docs(
            "--set", "shards.replicas=6",
            "--set", "multiRaft.enabled=true",
            "--set", "pdb.shards.minAvailable=5",
        )
        self.assertEqual(
            self._find_doc(docs_override_min, "PodDisruptionBudget", "-shard-pdb")["spec"].get("minAvailable"),
            5,
        )

        docs_override_max = self._render_docs(
            "--set", "shards.replicas=6",
            "--set", "multiRaft.enabled=true",
            "--set", "pdb.shards.maxUnavailable=2",
        )
        self.assertEqual(
            self._find_doc(docs_override_max, "PodDisruptionBudget", "-shard-pdb")["spec"].get("maxUnavailable"),
            2,
        )

        # Legacy podDisruptionBudget.enabled=true path defaults Multi-Raft shard PDB to maxUnavailable: 1
        # and still honors explicit pdb.shards.maxUnavailable / pdb.shards.minAvailable overrides.
        docs_legacy = self._render_docs(
            "--set", "podDisruptionBudget.enabled=true",
            "--set", "shards.replicas=6",
            "--set", "multiRaft.enabled=true",
        )
        shard_pdb_legacy = self._find_doc(docs_legacy, "PodDisruptionBudget", "-shard-pdb")
        self.assertEqual(shard_pdb_legacy["spec"].get("maxUnavailable"), 1)
        self.assertNotIn("minAvailable", shard_pdb_legacy["spec"])

        docs_legacy_max = self._render_docs(
            "--set", "podDisruptionBudget.enabled=true",
            "--set", "shards.replicas=6",
            "--set", "multiRaft.enabled=true",
            "--set", "pdb.shards.maxUnavailable=2",
        )
        shard_pdb_legacy_max = self._find_doc(docs_legacy_max, "PodDisruptionBudget", "-shard-pdb")
        self.assertEqual(shard_pdb_legacy_max["spec"].get("maxUnavailable"), 2)
        self.assertNotIn("minAvailable", shard_pdb_legacy_max["spec"])

        docs_legacy_min = self._render_docs(
            "--set", "podDisruptionBudget.enabled=true",
            "--set", "shards.replicas=6",
            "--set", "multiRaft.enabled=true",
            "--set", "pdb.shards.minAvailable=5",
        )
        shard_pdb_legacy_min = self._find_doc(docs_legacy_min, "PodDisruptionBudget", "-shard-pdb")
        self.assertEqual(shard_pdb_legacy_min["spec"].get("minAvailable"), 5)
        self.assertNotIn("maxUnavailable", shard_pdb_legacy_min["spec"])

        bad_legacy_both = self._run_helm(
            "--set", "podDisruptionBudget.enabled=true",
            "--set", "shards.replicas=6",
            "--set", "multiRaft.enabled=true",
            "--set", "pdb.shards.maxUnavailable=1",
            "--set", "pdb.shards.minAvailable=5",
            check=False,
        )
        self.assertNotEqual(bad_legacy_both.returncode, 0)
        self.assertIn("pdb.shards cannot set both", bad_legacy_both.stderr)

    def test_raft_pdb_quorum_only_for_three_or_more_and_preserves_user_values(self):
        # Test BOTH templates/pdb.yaml (default) and legacy templates/raft.yaml (podDisruptionBudget.enabled=true).
        for mode_name, mode_args in (
            ("pdb.yaml", ()),
            ("legacy raft.yaml", ("--set", "podDisruptionBudget.enabled=true")),
        ):
            # Quorum lower limit applies for 3+ Raft members when raft.minAvailable is unset.
            for replicas, expected_min in ((1, 0), (2, 1), (3, 2), (5, 3), (7, 4)):
                with self.subTest(mode=mode_name, replicas=replicas, explicit=None):
                    docs = self._render_docs(*mode_args, "--set", f"raft.replicas={replicas}")
                    raft_pdb = self._find_doc(docs, "PodDisruptionBudget", "-raft-pdb")
                    self.assertEqual(raft_pdb["spec"].get("minAvailable"), expected_min)

            # Explicit raft.minAvailable values always stay, including 0, low overrides, high values, and percentages.
            for replicas, explicit, expected in (
                (1, "0", 0),
                (2, "1", 1),
                (3, "0", 0),
                (5, "1", 1),
                (5, "4", 4),
                (5, "50%", "50%"),
            ):
                with self.subTest(mode=mode_name, replicas=replicas, explicit=explicit):
                    docs = self._render_docs(
                        *mode_args,
                        "--set", f"raft.replicas={replicas}",
                        "--set", f"raft.minAvailable={explicit}",
                    )
                    raft_pdb = self._find_doc(docs, "PodDisruptionBudget", "-raft-pdb")
                    self.assertEqual(raft_pdb["spec"].get("minAvailable"), expected)

        # Explicit pdb.raft.minAvailable and pdb.raft.maxUnavailable always win in BOTH pdb.yaml and legacy raft.yaml.
        for mode_name, mode_args in (
            ("pdb.yaml", ()),
            ("legacy raft.yaml", ("--set", "podDisruptionBudget.enabled=true")),
        ):
            with self.subTest(mode=mode_name, override="pdb.raft.minAvailable"):
                docs_pdb_min = self._render_docs(*mode_args, "--set", "raft.replicas=5", "--set", "pdb.raft.minAvailable=1")
                raft_pdb_min = self._find_doc(docs_pdb_min, "PodDisruptionBudget", "-raft-pdb")
                self.assertEqual(raft_pdb_min["spec"].get("minAvailable"), 1)
                self.assertNotIn("maxUnavailable", raft_pdb_min["spec"])

            with self.subTest(mode=mode_name, override="pdb.raft.maxUnavailable"):
                docs_pdb_max = self._render_docs(*mode_args, "--set", "raft.replicas=5", "--set", "pdb.raft.maxUnavailable=2")
                raft_pdb_max = self._find_doc(docs_pdb_max, "PodDisruptionBudget", "-raft-pdb")
                self.assertEqual(raft_pdb_max["spec"].get("maxUnavailable"), 2)
                self.assertNotIn("minAvailable", raft_pdb_max["spec"])

            with self.subTest(mode=mode_name, override="pdb.raft both rejected"):
                bad_both = self._run_helm(
                    *mode_args,
                    "--set", "raft.replicas=5",
                    "--set", "pdb.raft.minAvailable=1",
                    "--set", "pdb.raft.maxUnavailable=2",
                    check=False,
                )
                self.assertNotEqual(bad_both.returncode, 0)
                self.assertIn("pdb.raft cannot set both", bad_both.stderr)

    def test_backup_verify_alert_scopes_to_latest_finished_job_and_keeps_job_name(self):
        docs = self._render_docs("--set", "monitoring.prometheusRule.enabled=true")
        pr = self._find_doc(docs, "PrometheusRule", "-alerts")
        rules = [r for g in pr["spec"]["groups"] for r in g.get("rules", [])]
        alert = next(r for r in rules if r.get("alert") == "TrajectDbBackupVerifyJobFailed")
        self.assertEqual(alert.get("for"), "0m")
        expr = alert["expr"]

        self.assertNotIn("max(kube_job_status_failed", expr)
        self.assertIn("kube_job_status_failed{", expr)
        self.assertIn("kube_job_status_succeeded{", expr)
        self.assertIn("kube_job_status_active{", expr)
        self.assertIn("kube_job_status_start_time{", expr)
        self.assertIn("on (namespace, job_name)", expr)
        self.assertIn("== on (namespace) group_left", expr)
        self.assertIn("max by (namespace)", expr)
        # Verify balanced parentheses in the PromQL expression.
        depth = 0
        for ch in expr:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                self.assertGreaterEqual(depth, 0, f"unmatched ')' in PromQL expr: {expr}")
        self.assertEqual(depth, 0, f"unclosed '(' in PromQL expr: {expr}")


if __name__ == "__main__":
    unittest.main()

