#!/usr/bin/env python3
"""TRA-173 checks for the raw Kubernetes manifests, chart text and the local-dev overlay.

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
LOCAL_DEV = CHART_DIR / "values" / "values-local-dev.yaml"
BAREMETAL = CHART_DIR / "values" / "values-baremetal-minio.yaml"
RAW_DIR = REPO_ROOT / "deploy" / "kubernetes"
GRAFANA_PGWIRE = REPO_ROOT / "deploy" / "grafana" / "provisioning" / "datasources" / "trajectdb-pgwire.yaml"
# The tag, plus an optional pinned digest after it.
IMAGE_REF = re.compile(r"ghcr\.io/future-agi/trajectdb:([A-Za-z0-9_.-]+)(?:@sha256:[0-9a-f]{64})?")


def cargo_version():
    package = (REPO_ROOT / "Cargo.toml").read_text(encoding="utf-8").split("[package]", 1)[1]
    return re.search(r'(?m)^version\s*=\s*"([^"]+)"', package).group(1)


class TestRawManifestsAndChartText(unittest.TestCase):
    """Static checks; they need no helm CLI."""

    def test_raw_manifest_images_use_the_release_tag(self):
        expected = f"v{cargo_version()}"
        seen = 0
        for path in sorted(RAW_DIR.glob("*.yaml")):
            for match in IMAGE_REF.finditer(path.read_text(encoding="utf-8")):
                seen += 1
                self.assertEqual(
                    match.group(1), expected,
                    f"{path.relative_to(REPO_ROOT)}: image tag {match.group(1)}, expected {expected} "
                    "(the version in Cargo.toml)",
                )
        self.assertGreater(seen, 0, "no ghcr.io/future-agi/trajectdb image reference under deploy/kubernetes")

    def test_raw_manifest_readme_describes_only_what_exists(self):
        readme = (RAW_DIR / "README.md").read_text(encoding="utf-8")
        # No digest variable, renderer or 0.3.0 pin exists in the repository.
        for stale in ("TRAJECTDB_IMAGE_DIGEST", "renderer", "0.3.0"):
            self.assertNotIn(stale, readme, f"deploy/kubernetes/README.md still mentions {stale}")
        self.assertIn(Path(__file__).name, readme, "the README must name the tag check")

    def test_pgwire_clients_target_the_coordinator_service(self):
        notes = (CHART_DIR / "templates" / "NOTES.txt").read_text(encoding="utf-8")
        self.assertNotRegex(
            notes, r"-shards\.\{\{ \.Release\.Namespace \}\}\.svc\.cluster\.local:5432",
            "NOTES.txt points PGwire clients at the headless shard Service",
        )
        self.assertIn(
            '{{ include "trajectdb.fullname" . }}.{{ .Release.Namespace }}.svc.cluster.local:'
            "{{ .Values.pgwire.port | default 5432 }}",
            notes,
        )
        self.assertIn("pgwire.enabled", notes)
        datasource = GRAFANA_PGWIRE.read_text(encoding="utf-8")
        dashboards = (REPO_ROOT / "deploy" / "grafana" / "provisioning" / "dashboards" / "trajectdb.yaml").read_text(
            encoding="utf-8"
        )
        # Grafana provisioning supports $VAR / ${VAR} only, never shell fallback defaults.
        self.assertNotRegex(datasource, r"(?m)^\s*[^#\n]*\$\{[^}]*:-", "Grafana provisioning does not support shell default syntax")
        self.assertNotRegex(dashboards, r"(?m)^\s*[^#\n]*\$\{[^}]*:-", "Grafana dashboard provisioning does not support shell default syntax")
        self.assertRegex(datasource, r"(?m)^\s*url: \$\{TRAJECTDB_PGWIRE_ADDR\}\s*$")
        # The coordinator Service example targets a release named trajectdb in namespace trajectdb.
        self.assertIn("trajectdb.trajectdb.svc.cluster.local:5432", datasource)
        self.assertRegex(dashboards, r"(?m)^\s*path: /var/lib/grafana/dashboards/trajectdb\s*$")

    def test_backup_verify_is_described_as_a_drill_that_keeps_nothing(self):
        values = VALUES_FILE.read_text(encoding="utf-8")
        comment = values.split("\nbackupVerify:", 1)[0].rsplit("\n\n", 1)[1]
        self.assertNotIn("Scheduled backup", comment)
        self.assertIn("Verify-only", comment)
        self.assertIn("DELETES", comment)
        cronjob = (CHART_DIR / "templates" / "backup-verify-cronjob.yaml").read_text(encoding="utf-8")
        # The job still deletes each verified backup, so its log must not call it a PITR backup.
        self.assertIn('rm -rf "${BACKUP_DIR}"', cronjob)
        self.assertNotIn("PITR backup", cronjob)
        self.assertIn("no backup is kept", cronjob)

    def test_metrics_clients_use_the_internal_health_service(self):
        notes = (CHART_DIR / "templates" / "NOTES.txt").read_text(encoding="utf-8")
        self.assertIn(
            '{{ include "trajectdb.fullname" . }}-health.{{ .Release.Namespace }}.svc.cluster.local:8081/metrics',
            notes,
        )
        soak = (REPO_ROOT / "deploy" / "k8s-sandbox" / "sandbox-soak-job.yaml").read_text(encoding="utf-8")
        # The public coordinator Service no longer carries :8081, so the soak job polls <release>-health.
        self.assertIn(
            'TDB_HEALTH_URL: "http://trajectdb-sandbox-health.trajectdb-sandbox.svc.cluster.local:8081"', soak
        )

    def test_alert_runbook_urls_name_a_published_page(self):
        rules = (CHART_DIR / "templates" / "prometheusrule.yaml").read_text(encoding="utf-8")
        urls = re.findall(r'(?m)^\s+runbook_url: "(.*)"$', rules)
        self.assertGreater(len(urls), 0)
        for url in urls:
            slug = re.fullmatch(r"\{\{ \$runbook \}\}/([a-z-]+)/", url)
            self.assertIsNotNone(slug, f"runbook_url {url} must be the page slug followed by a slash")
            page = REPO_ROOT / "docs" / "operations" / "alerts" / f"{slug.group(1)}.md"
            self.assertTrue(page.is_file(), f"no runbook page for {url}")

    def test_compose_publishes_only_the_coordinator_on_host_loopback(self):
        compose = (REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
        blocks = re.findall(r"(?m)^    ports:\n((?:      - .*\n)+)", compose)
        published = [m for block in blocks for m in re.findall(r'(?m)^      - "?([^"\n]+)"?$', block)]
        self.assertEqual(published, ["127.0.0.1:4318:4318"])
        # The header names the generator that writes ./deploy/local-secrets.
        self.assertIn("./scripts/generate_compose_secrets.sh", compose)
        self.assertTrue((REPO_ROOT / "scripts" / "generate_compose_secrets.sh").is_file())

    def test_prebuilt_image_version_comes_from_the_release_build_arg(self):
        prebuilt = (REPO_ROOT / "deploy" / "Dockerfile.prebuilt").read_text(encoding="utf-8")
        # No stale default version label when the build arg is missing.
        self.assertRegex(prebuilt, r"(?m)^ARG TRAJECTDB_VERSION$")
        release = (REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        self.assertIn("TRAJECTDB_VERSION=${{ github.ref_name }}", release)

    def test_dockerfiles_precreate_coordinator_state_dir_for_nonroot_uid(self):
        for rel in ("Dockerfile", "deploy/Dockerfile.prebuilt"):
            with self.subTest(dockerfile=rel):
                text = (REPO_ROOT / rel).read_text(encoding="utf-8")
                self.assertIn("/var/lib/trajectdb-coord", text)
                self.assertIn("chown -R 10001:10001 /data /tmp/trajectdb /var/lib/trajectdb-coord", text)

    def test_raw_k8s_manifests_headless_kms_and_networkpolicy(self):
        shards = (RAW_DIR / "shards-statefulset.yaml").read_text(encoding="utf-8")
        self.assertRegex(shards, r"(?m)^  publishNotReadyAddresses: true$")

        compactor = (RAW_DIR / "compactor-deployment.yaml").read_text(encoding="utf-8")
        gc_doc = [d for d in re.split(r"(?m)^---$", compactor) if "kind: CronJob" in d]
        self.assertEqual(len(gc_doc), 1)
        self.assertIn("imagePullPolicy: IfNotPresent", gc_doc[0])
        self.assertIn("activeDeadlineSeconds: 3600", gc_doc[0])
        self.assertIn("--kms-key-file", gc_doc[0])
        self.assertIn("/etc/trajectdb/kms/kms-keys", gc_doc[0])
        self.assertIn("secretName: trajectdb-kms", gc_doc[0])
        self.assertIn("resources:", gc_doc[0])

        coord = (RAW_DIR / "coordinator-deployment.yaml").read_text(encoding="utf-8")
        self.assertIn("--kms-key-file", coord)
        self.assertIn("/etc/trajectdb/kms/kms-keys", coord)
        self.assertIn("secretName: trajectdb-kms", coord)

        netpol = (RAW_DIR / "networkpolicy.yaml").read_text(encoding="utf-8")
        self.assertIn("name: trajectdb-gc-netpol", netpol)
        self.assertIn("port: 5432", netpol)
        shards_np = [d for d in re.split(r"(?m)^---$", netpol) if "name: trajectdb-shards-netpol" in d]
        self.assertEqual(len(shards_np), 1)
        # Allow shard preStop self-flush ingress and egress on :4318.
        self.assertRegex(shards_np[0], r"egress:\n\s+- to:\n\s+- podSelector:\n\s+matchLabels:\n\s+app: trajectdb-shard")

    def test_sandbox_readme_uses_valid_kms_format_and_kind_flags(self):
        readme = (REPO_ROOT / "deploy" / "k8s-sandbox" / "README.md").read_text(encoding="utf-8")
        self.assertNotIn('--from-literal=kms-keys="v1:', readme)
        self.assertIn('--from-literal=kms-keys="${SANDBOX_KMS_KEY}"', readme)
        self.assertIn("--set tls.enabled=false --set allowInsecureBind=true", readme)


@unittest.skipUnless(shutil.which("helm"), "helm CLI not installed")
class TestLocalDevOverlayInsecureBind(unittest.TestCase):
    """values-local-dev.yaml must make the chart pass --allow-insecure-bind, and only there."""

    def _render(self, *extra_args):
        cmd = ["helm", "template", "trajectdb", str(CHART_DIR), *extra_args]
        res = subprocess.run(cmd, capture_output=True, text=True, cwd=str(REPO_ROOT))
        self.assertEqual(res.returncode, 0, res.stderr)
        return res.stdout

    def _workload(self, rendered, kind, name):
        docs = [
            d for d in re.split(r"(?m)^---$", rendered)
            if re.search(rf"(?m)^kind: {kind}$", d) and re.search(rf"(?m)^  name: {re.escape(name)}$", d)
        ]
        self.assertEqual(len(docs), 1, f"expected exactly one {kind} named {name}")
        return docs[0]

    def test_local_dev_overlay_passes_allow_insecure_bind(self):
        out = self._render("-f", str(LOCAL_DEV))
        shard = self._workload(out, "StatefulSet", "trajectdb-shard")
        coordinator = self._workload(out, "Deployment", "trajectdb-coordinator")
        for name, doc in (("shard StatefulSet", shard), ("coordinator Deployment", coordinator)):
            self.assertRegex(doc, r"(?m)^\s+- --allow-insecure-bind$", f"local-dev {name} lacks --allow-insecure-bind")
            self.assertNotIn("--tls-cert", doc, f"local-dev {name} unexpectedly enables TLS")

    def test_default_install_never_passes_allow_insecure_bind(self):
        self.assertNotIn("--allow-insecure-bind", self._render())

    def test_tls_install_ignores_allow_insecure_bind(self):
        self.assertNotIn("--allow-insecure-bind", self._render("--set", "allowInsecureBind=true"))

    def _allowed_hosts(self, rendered):
        config = self._workload(rendered, "ConfigMap", "trajectdb-config")
        match = re.search(r'(?m)^  TRAJECTDB_ALLOWED_HOSTS: "([^"]*)"$', config)
        return match.group(1).split(",") if match else None

    def test_local_dev_overlay_allowlists_in_cluster_hosts(self):
        # Without API keys a server rejects non-loopback Host headers unless allowlisted, so the
        # coordinator's forwarded writes need the shard FQDNs exactly as it sends them.
        hosts = self._allowed_hosts(self._render("-f", str(LOCAL_DEV), "--namespace", "trajectdb-dev"))
        self.assertIsNotNone(hosts, "local-dev ConfigMap lacks TRAJECTDB_ALLOWED_HOSTS")
        # Loopback names without a port: once the list is set, a 0.0.0.0 listener accepts only listed
        # hosts, and kubectl port-forward sends Host 127.0.0.1:<local port> or localhost:<local port>.
        for loopback in ("localhost", "127.0.0.1", "[::1]"):
            self.assertIn(loopback, hosts)
        for expected in (
            "trajectdb-shard-0.trajectdb-shards.trajectdb-dev.svc.cluster.local:4318",
            "trajectdb-shard-0.trajectdb-shards.trajectdb-dev.svc.cluster.local",
            "trajectdb.trajectdb-dev.svc.cluster.local:4318",
            "trajectdb:4318",
        ):
            self.assertIn(expected, hosts)
        self.assertNotIn("*", hosts)
        # <svc>.<namespace> can be a public domain name (namespace "app", "io", ...): never listed.
        for short in ("trajectdb.trajectdb-dev", "trajectdb.trajectdb-dev:4318"):
            self.assertNotIn(short, hosts)
        self.assertFalse(any("readers" in h for h in hosts), "reader names are never listed")

    def test_allowed_hosts_follow_the_shard_count(self):
        hosts = self._allowed_hosts(self._render(
            "-f", str(LOCAL_DEV), "--namespace", "dev", "--set", "shards.replicas=3",
        ))
        for i in range(3):
            self.assertIn(f"trajectdb-shard-{i}.trajectdb-shards.dev.svc.cluster.local:4318", hosts)
        self.assertNotIn("trajectdb-shard-3.trajectdb-shards.dev.svc.cluster.local:4318", hosts)

    def test_local_dev_readers_also_accept_their_pod_ip(self):
        # The coordinator calls readers by pod IP and sends it as Host.
        out = self._render("-f", str(LOCAL_DEV), "--namespace", "trajectdb-dev", "--set", "readers.enabled=true")
        readers = self._workload(out, "StatefulSet", "trajectdb-readers")
        self.assertRegex(readers, r"(?m)^\s+- name: POD_IP\n\s+valueFrom:\n\s+fieldRef:\n\s+fieldPath: status\.podIP$")
        match = re.search(r'(?m)^\s+- name: TRAJECTDB_ALLOWED_HOSTS\n\s+value: "([^"]*)"$', readers)
        self.assertIsNotNone(match, "local-dev reader pods lack their own TRAJECTDB_ALLOWED_HOSTS")
        hosts = match.group(1).split(",")
        for expected in (
            "trajectdb-readers.trajectdb-dev.svc.cluster.local",
            "trajectdb-readers.trajectdb-dev.svc.cluster.local:4318",
            "$(POD_NAME).trajectdb-readers.trajectdb-dev.svc.cluster.local",
            "$(POD_NAME).trajectdb-readers.trajectdb-dev.svc.cluster.local:4318",
            "$(POD_IP):4318",
            "[$(POD_IP)]:4318",
            "127.0.0.1",
            "trajectdb.trajectdb-dev.svc.cluster.local:4318",
        ):
            self.assertIn(expected, hosts)
        # POD_NAME and POD_IP must be defined before the variable that expands them.
        self.assertLess(readers.index("name: POD_NAME"), readers.index("name: TRAJECTDB_ALLOWED_HOSTS"))
        self.assertLess(readers.index("name: POD_IP"), readers.index("name: TRAJECTDB_ALLOWED_HOSTS"))

    def test_authenticated_readers_get_no_pod_ip_allowlist(self):
        out = self._render("-f", str(LOCAL_DEV), "--set", "readers.enabled=true", "--set", "auth.enabled=true")
        readers = self._workload(out, "StatefulSet", "trajectdb-readers")
        self.assertNotIn("TRAJECTDB_ALLOWED_HOSTS", readers)
        self.assertNotIn("status.podIP", readers)

    def test_authenticated_installs_set_no_host_allowlist(self):
        self.assertIsNone(self._allowed_hosts(self._render()))
        self.assertIsNone(self._allowed_hosts(self._render("-f", str(LOCAL_DEV), "--set", "auth.enabled=true")))


@unittest.skipUnless(shutil.which("helm"), "helm CLI not installed")
class TestChartServicesSecretsAndAlerts(unittest.TestCase):
    """Health Service split, private object-store CA, required Secret names and the Raft quorum rule."""

    def _template(self, *extra_args):
        cmd = ["helm", "template", "trajectdb", str(CHART_DIR), *extra_args]
        return subprocess.run(cmd, capture_output=True, text=True, cwd=str(REPO_ROOT))

    def _render(self, *extra_args):
        res = self._template(*extra_args)
        self.assertEqual(res.returncode, 0, res.stderr)
        return res.stdout

    def _doc(self, rendered, kind, name):
        docs = [
            d for d in re.split(r"(?m)^---$", rendered)
            if re.search(rf"(?m)^kind: {kind}$", d) and re.search(rf"(?m)^  name: {re.escape(name)}$", d)
        ]
        self.assertEqual(len(docs), 1, f"expected exactly one {kind} named {name}")
        return docs[0]

    def test_health_port_stays_on_an_internal_service(self):
        # The bare-metal overlay publishes the coordinator through a LoadBalancer.
        out = self._render("-f", str(BAREMETAL))
        public = self._doc(out, "Service", "trajectdb")
        self.assertRegex(public, r"(?m)^  type: LoadBalancer$")
        self.assertRegex(public, r"- name: https-otlp\n\s+port: 4318\n")
        self.assertNotIn("8081", public)
        self.assertNotRegex(public, r"(?m)^\s+- name: health$")
        health = self._doc(out, "Service", "trajectdb-health")
        self.assertRegex(health, r"(?m)^  type: ClusterIP$")
        self.assertRegex(health, r"(?m)^  selector:\n    app: trajectdb-coordinator$")
        self.assertRegex(health, r"- name: health\n\s+port: 8081\n\s+targetPort: 8081\n")
        # The ServiceMonitor selects Services by release instance and scrapes their `health` port.
        self.assertRegex(health, r"(?m)^    app\.kubernetes\.io/instance: trajectdb$")

    def test_object_store_ca_secret_reaches_every_object_store_reader(self):
        default = self._render()
        self.assertNotIn("TRAJECTDB_S3_CA_CERT", default)
        self.assertNotIn("object-store-ca", default)
        out = self._render(
            "-f", str(BAREMETAL),
            "--set", "objectStore.caSecret=minio-root-ca",
            "--set", "readers.enabled=true",
            "--set", "pgMirror.enabled=true",
            "--set", "pgMirror.credentialsSecret=pg-mirror-creds",
        )
        config = self._doc(out, "ConfigMap", "trajectdb-config")
        self.assertIn('  TRAJECTDB_S3_CA_CERT: "/etc/trajectdb/object-store-ca/ca.crt"\n', config)
        for kind, name in (
            ("StatefulSet", "trajectdb-shard"),
            ("StatefulSet", "trajectdb-readers"),
            ("Deployment", "trajectdb-compactor"),
            ("CronJob", "trajectdb-gc"),
            ("Deployment", "trajectdb-pg-mirror"),
        ):
            with self.subTest(workload=name):
                doc = self._doc(out, kind, name)
                self.assertRegex(
                    doc, r"- name: object-store-ca\n\s+mountPath: /etc/trajectdb/object-store-ca\n\s+readOnly: true\n"
                )
                self.assertRegex(
                    doc,
                    r'- name: object-store-ca\n\s+secret:\n\s+secretName: "minio-root-ca"\n'
                    r"\s+items:\n\s+- key: ca\.crt\n\s+path: ca\.crt\n",
                )
        # The coordinator and Raft never open the object store.
        for kind, name in (("Deployment", "trajectdb-coordinator"), ("StatefulSet", "trajectdb-raft")):
            with self.subTest(workload=name):
                self.assertNotIn("object-store-ca", self._doc(out, kind, name))

    def test_empty_secret_names_fail_rendering(self):
        cases = (
            (("--set", "tls.existingSecret="), "tls.existingSecret is required"),
            (("--set", "tls.clientAuth.enabled=true", "--set", "tls.clientAuth.caSecret="),
             "tls.clientAuth.caSecret is required"),
            (("--set", "raft.tls.existingSecret="), "raft.tls.existingSecret is required"),
            (("--set", "raft.tls.clientSecret="), "raft.tls.clientSecret is required"),
            (("--set", "auth.existingSecret="), "auth.existingSecret is required"),
            (("--set", "kms.existingSecret="), "kms.existingSecret is required"),
            # Role Secrets still fall back to meshTls.existingSecret; both empty (CSI shards) must fail.
            (("--set", "meshTls.csi.enabled=true", "--set", "meshTls.existingSecret=",
              "--set", "meshTls.coordinatorSecret="),
             "meshTls.coordinatorSecret or meshTls.existingSecret is required"),
            (("--set", "meshTls.csi.enabled=true", "--set", "meshTls.existingSecret=",
              "--set", "readers.enabled=true", "--set", "meshTls.readersSecret="),
             "meshTls.readersSecret or meshTls.existingSecret is required"),
        )
        for args, message in cases:
            with self.subTest(args=args):
                res = self._template(*args)
                self.assertNotEqual(res.returncode, 0, f"expected a render failure for {args}")
                self.assertIn(message, res.stderr)

    def test_role_secret_fallback_is_kept(self):
        coordinator = self._doc(self._render("--set", "meshTls.coordinatorSecret="), "Deployment", "trajectdb-coordinator")
        self.assertRegex(coordinator, r"- name: mesh-tls\n\s+secret:\n\s+secretName: trajectdb-mesh-tls\n")

    def test_raft_quorum_alert_follows_configured_replicas(self):
        for replicas, quorum in ((3, 2), (5, 3)):
            with self.subTest(replicas=replicas):
                out = self._render(
                    "--set", "monitoring.prometheusRule.enabled=true", "--set", f"raft.replicas={replicas}"
                )
                rules = self._doc(out, "PrometheusRule", "trajectdb-alerts")
                # Each raft pod counts once, and no series at all still fires.
                self.assertIn(f'pod=~"trajectdb-raft-[0-9]+"}})) or vector(0)) < {quorum}\n', rules)
                urls = re.findall(r'(?m)^\s+runbook_url: "([^"]+)"$', rules)
                self.assertGreater(len(urls), 0)
                for url in urls:
                    self.assertRegex(url, r"^https://future-agi\.github\.io/trajectdb/operations/alerts/[a-z-]+/$")
        out = self._render("--set", "monitoring.prometheusRule.enabled=true", "--set", "raft.enabled=false")
        rules = self._doc(out, "PrometheusRule", "trajectdb-alerts")
        self.assertNotIn("TrajectDbRaftQuorumDegraded", rules)
        self.assertIn("TrajectDbComponentNotReady", rules)

    def test_local_dev_overlay_disables_pdbs(self):
        out = self._render("-f", str(LOCAL_DEV))
        self.assertNotIn("kind: PodDisruptionBudget", out)

    def test_gc_cronjob_sets_image_pull_policy_and_resources(self):
        out = self._render()
        gc = self._doc(out, "CronJob", "trajectdb-gc")
        self.assertIn("imagePullPolicy: IfNotPresent", gc)
        self.assertIn("activeDeadlineSeconds: 3600", gc)
        self.assertRegex(gc, r"(?m)^\s+resources:\n\s+limits:\n\s+cpu: \"2\"")
        shards_svc = self._doc(out, "Service", "trajectdb-shards")
        self.assertRegex(shards_svc, r"(?m)^  publishNotReadyAddresses: true$")

    def test_raft_insecure_bind_and_topology_port_7001(self):
        tls_out = self._render()
        tls_raft = self._doc(tls_out, "StatefulSet", "trajectdb-raft")
        tls_coord = self._doc(tls_out, "Deployment", "trajectdb-coordinator")
        self.assertNotIn("--allow-insecure-bind", tls_raft)
        self.assertIn("https://trajectdb-raft-0.trajectdb-raft.default.svc.cluster.local:7001", tls_coord)

        dev_out = self._render(
            "--set", "tls.enabled=false",
            "--set", "allowInsecureBind=true",
            "--set", "raft.enabled=true",
        )
        dev_raft = self._doc(dev_out, "StatefulSet", "trajectdb-raft")
        dev_coord = self._doc(dev_out, "Deployment", "trajectdb-coordinator")
        self.assertRegex(dev_raft, r"(?m)^\s+- --allow-insecure-bind$")
        self.assertIn("http://trajectdb-raft-0.trajectdb-raft.default.svc.cluster.local:7001", dev_coord)
        self.assertNotIn(":8081", dev_coord.split("--raft-endpoints", 1)[1].splitlines()[1])

    def test_sandbox_local_kind_override_renders_cleanly(self):
        out = self._render(
            "-f", str(REPO_ROOT / "deploy" / "k8s-sandbox" / "trajectdb-values-sandbox.yaml"),
            "--set", "tls.enabled=false",
            "--set", "allowInsecureBind=true",
            "--set", "kms.enabled=false",
            "--set", "objectStore.primary=false",
            "--set", "readers.enabled=false",
            "--set", "compactor.enabled=false",
            "--set", "raft.enabled=false",
            "--set", "serviceMonitor.enabled=false",
        )
        self.assertIn("kind: StatefulSet", out)
        self.assertIn("- --allow-insecure-bind", out)


if __name__ == "__main__":
    unittest.main()
