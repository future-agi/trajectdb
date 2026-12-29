#!/usr/bin/env python3
"""Raw manifests: long-lived S3 keys as variables, or rotated credentials as a mounted file."""

import configparser
import re
import unittest
from pathlib import Path

import yaml

RAW = Path(__file__).resolve().parents[2] / "deploy" / "kubernetes"
SECRET = "trajectdb-s3-creds"
VARIABLE = "TRAJECTDB_S3_CREDS_FILE"


def load(name):
    return [d for d in yaml.safe_load_all((RAW / name).read_text(encoding="utf-8")) if isinstance(d, dict)]


def pod_specs():
    """Every raw workload that opens the object store, as (name, pod spec)."""
    out = []
    for name in ("shards-statefulset.yaml", "compactor-deployment.yaml"):
        for doc in load(name):
            if doc["kind"] in ("StatefulSet", "Deployment"):
                out.append((doc["metadata"]["name"], doc["spec"]["template"]["spec"]))
            elif doc["kind"] == "CronJob":
                out.append((doc["metadata"]["name"], doc["spec"]["jobTemplate"]["spec"]["template"]["spec"]))
    return out


def uncomment(text, start):
    """Return the commented block that starts at `# <start>` with the comment marks removed."""
    lines = text.splitlines()
    first = next(i for i, line in enumerate(lines) if line.strip().startswith(f"# {start}"))
    block = []
    for line in lines[first:]:
        if not line.strip().startswith("#"):
            break
        block.append(re.sub(r"^(\s*)# ", r"\1", line))
    return "\n".join(block)


class TestRawManifestS3Credentials(unittest.TestCase):
    def test_every_object_store_workload_mounts_the_secret_as_a_directory(self):
        specs = pod_specs()
        self.assertEqual([name for name, _ in specs], ["trajectdb-shard", "trajectdb-compactor", "trajectdb-gc"])
        for name, spec in specs:
            with self.subTest(workload=name):
                container = spec["containers"][0]
                # The variables stay, so a Secret with long-lived keys works as before.
                self.assertIn({"secretRef": {"name": SECRET}}, container["envFrom"])
                self.assertIn({"configMapRef": {"name": "trajectdb-config"}}, container["envFrom"])
                volumes = [v["name"] for v in spec["volumes"] if v.get("secret") == {"secretName": SECRET}]
                self.assertEqual(len(volumes), 1)
                mounts = [m for m in container["volumeMounts"] if m["name"] == volumes[0]]
                # Kubernetes never updates a subPath mount, and `items` would require the key to exist.
                self.assertEqual(
                    mounts, [{"name": volumes[0], "mountPath": "/etc/trajectdb/s3-creds", "readOnly": True}]
                )

    def test_file_is_off_by_default_and_its_path_matches_mount_and_key(self):
        text = (RAW / "configmap.yaml").read_text(encoding="utf-8")
        self.assertNotIn(VARIABLE, load("configmap.yaml")[0]["data"])
        setting = yaml.safe_load(uncomment(text, VARIABLE))
        directory, key = setting[VARIABLE].rsplit("/", 1)
        self.assertEqual(directory, "/etc/trajectdb/s3-creds")

        example = (RAW / "secrets-example.yaml").read_text(encoding="utf-8")
        document = yaml.safe_load(uncomment(example, f"{key}: |"))[key]
        parsed = configparser.ConfigParser()
        parsed.read_string(document)
        self.assertEqual(
            set(parsed["default"]), {"aws_access_key_id", "aws_secret_access_key", "aws_session_token"}
        )

    def test_example_secret_defaults_to_long_lived_keys(self):
        secret = next(d for d in load("secrets-example.yaml") if d["metadata"]["name"] == SECRET)
        self.assertEqual(
            set(secret["stringData"]), {"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"}
        )
        self.assertEqual(secret["stringData"]["AWS_SESSION_TOKEN"], "")


if __name__ == "__main__":
    unittest.main()
