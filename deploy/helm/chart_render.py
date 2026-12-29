"""Shared by the chart tests: render with the helm CLI and read the result as YAML."""

import contextlib
import shutil
import subprocess
import tempfile
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
CHART_DIR = REPO_ROOT / "deploy" / "helm" / "trajectdb"
RAW_DIR = REPO_ROOT / "deploy" / "kubernetes"
SANDBOX_DIR = REPO_ROOT / "deploy" / "k8s-sandbox"
FIXTURES = REPO_ROOT / "deploy" / "helm" / "fixtures"
HAVE_HELM = shutil.which("helm") is not None
SHARD = "tdb-shard"
COORDINATOR = "tdb-coordinator"


def run_template(*args, chart=CHART_DIR):
    """Run `helm template tdb <chart>` and return the finished process."""
    return subprocess.run(
        ["helm", "template", "tdb", str(chart), "-n", "ns", *map(str, args)],
        capture_output=True,
        text=True,
        cwd=str(REPO_ROOT),
    )


def render(*args, chart=CHART_DIR):
    """Return the rendered documents. A failed render or invalid YAML raises."""
    res = run_template(*args, chart=chart)
    if res.returncode != 0:
        raise AssertionError(f"helm template {args} failed:\n{res.stderr}")
    return [d for d in yaml.safe_load_all(res.stdout) if d]


def sets(*pairs):
    return [arg for pair in pairs for arg in ("--set", pair)]


@contextlib.contextmanager
def chart_with_saved_values(fixture="v1.12.0-values.yaml"):
    """A chart copy whose defaults are the values that an earlier release saved."""
    with tempfile.TemporaryDirectory() as td:
        chart = Path(td) / "trajectdb"
        shutil.copytree(CHART_DIR, chart)
        shutil.copyfile(FIXTURES / fixture, chart / "values.yaml")
        yield chart


def load_yaml(path):
    return [d for d in yaml.safe_load_all(Path(path).read_text(encoding="utf-8")) if d]


def select(docs, kind, name=None):
    return [d for d in docs if d["kind"] == kind and name in (None, d["metadata"]["name"])]


def one(docs, kind, name):
    found = select(docs, kind, name)
    if len(found) != 1:
        raise AssertionError(f"expected one {kind} {name}, found {len(found)}")
    return found[0]


def pod_spec(workload):
    return workload["spec"]["template"]["spec"]


def container(workload, name, init=False):
    items = pod_spec(workload).get("initContainers" if init else "containers", [])
    found = [c for c in items if c["name"] == name]
    if len(found) != 1:
        raise AssertionError(f"expected one container {name}, found {len(found)}")
    return found[0]


def flag_values(args, flag):
    """The arguments that follow each occurrence of `flag`."""
    return [args[i + 1] for i, arg in enumerate(args) if arg == flag]


def env_values(spec, name):
    return [e.get("value") for e in spec.get("env", []) if e["name"] == name]


def mebibytes(quantity):
    units = {"Ki": 1 / 1024, "Mi": 1, "Gi": 1024, "Ti": 1024 * 1024}
    return float(quantity[:-2]) * units[quantity[-2:]]
