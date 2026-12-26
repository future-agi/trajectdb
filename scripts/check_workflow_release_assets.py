#!/usr/bin/env python3
"""Ensure one workflow owns the GitHub Release assets and attaches the Python SDK.

Two checks over a workflows directory (default `.github/workflows`):

1. At most one workflow may create a GitHub Release or upload assets to one. A step counts when
   it uses `softprops/action-gh-release` or its `run` script calls `gh release create`,
   `gh release upload` or `gh release edit`. Two owners race: `publish-private.yml` used to poll
   for the Release that `release.yml` creates in its last job, and when the Release did not exist
   yet it exited 0 without attaching the wheel and sdist.
2. In the owning workflow, every job that creates the Release must list in `needs` a job that
   builds the wheel and sdist from `sdk/python` (`python3 -m build`) and uploads
   `sdk/python/dist` as an artifact whose name the Release job downloads. A later
   `softprops/action-gh-release` step in that job must have a `files` glob that matches both a
   wheel and an sdist in the directory the artifact is downloaded into: `<path>` for a download
   by `name`, otherwise `<path>/<artifact>` unless the download sets `merge-multiple: true`. The
   wheel and sdist are then attached in the same job that creates the Release. Files that a
   `gh release` run step uploads are not read, so such a step does not satisfy this check.

Exit 0 when both hold, 1 on a violation, 2 when no workflow file is found.
"""

from __future__ import annotations

import fnmatch
import pathlib
import re
import sys

import yaml

RELEASE_ACTION = "softprops/action-gh-release"
GH_RELEASE_WRITE_RE = re.compile(r"\bgh\s+release\s+(?:create|upload|edit)\b")
PY_BUILD_RE = re.compile(r"\bpython3?\s+-m\s+build\b")
SDK_DIR = "sdk/python"
SDK_DIST = "sdk/python/dist"
# File names a wheel and an sdist of the SDK (`trajectdb` in sdk/python/pyproject.toml) could
# have. A release step's `files` must match both in the directory the SDK artifact lands in.
SDK_PROBES = ("trajectdb-0.0.0-py3-none-any.whl", "trajectdb-0.0.0.tar.gz")
WORKSPACE_RE = re.compile(r"^\$\{\{\s*github\.workspace\s*\}\}/?")


def load_jobs(path: pathlib.Path) -> dict[str, dict]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        return {}
    jobs = data.get("jobs") or {}
    if not isinstance(jobs, dict):
        return {}
    return {str(name): job for name, job in jobs.items() if isinstance(job, dict)}


def steps_of(job: dict) -> list[dict]:
    steps = job.get("steps") or []
    if not isinstance(steps, list):
        return []
    return [s for s in steps if isinstance(s, dict)]


def needs_of(job: dict) -> list[str]:
    needs = job.get("needs")
    if isinstance(needs, str):
        return [needs]
    if isinstance(needs, list):
        return [str(n) for n in needs]
    return []


def with_of(step: dict) -> dict:
    cfg = step.get("with") or {}
    return cfg if isinstance(cfg, dict) else {}


def writes_release(step: dict) -> bool:
    if RELEASE_ACTION in str(step.get("uses", "")):
        return True
    run = step.get("run")
    return isinstance(run, str) and GH_RELEASE_WRITE_RE.search(run) is not None


def release_jobs(jobs: dict[str, dict]) -> list[str]:
    return [name for name, job in jobs.items() if any(writes_release(s) for s in steps_of(job))]


def builds_python_sdk(job: dict) -> bool:
    for step in steps_of(job):
        run = step.get("run")
        if not isinstance(run, str) or PY_BUILD_RE.search(run) is None:
            continue
        workdir = str(step.get("working-directory", "")).strip().rstrip("/")
        if workdir == SDK_DIR or SDK_DIR in run:
            return True
    return False


def sdk_artifact_names(job: dict) -> list[str]:
    names = []
    for step in steps_of(job):
        if "actions/upload-artifact" not in str(step.get("uses", "")):
            continue
        cfg = with_of(step)
        if SDK_DIST in str(cfg.get("path", "")) and cfg.get("name"):
            names.append(str(cfg["name"]))
    return names


def is_true(value: object) -> bool:
    return value is True or str(value).strip().lower() == "true"


def norm_path(path: str) -> str:
    """Workspace-relative path or glob without `${{ github.workspace }}/`, `./` or a final `/`."""
    p = WORKSPACE_RE.sub("", path.strip())
    while p.startswith("./"):
        p = p[2:]
    p = p.rstrip("/")
    return "" if p == "." else p


def sdk_download_dirs(job: dict, artifact: str) -> list[tuple[int, str]]:
    """`(step index, directory)` for each download step of `job` that fetches `artifact`.

    The directory is where the artifact's files land, relative to the workspace (`""` for the
    workspace itself). With `name`, download-artifact puts the files straight into `path`. With
    `pattern`, or with neither input (every artifact of the run), each artifact gets its own
    `<path>/<artifact>` directory unless `merge-multiple` is true.
    """
    dirs = []
    for index, step in enumerate(steps_of(job)):
        if "actions/download-artifact" not in str(step.get("uses", "")):
            continue
        cfg = with_of(step)
        base = norm_path(str(cfg.get("path") or "."))
        if cfg.get("name"):
            if not fnmatch.fnmatchcase(artifact, str(cfg["name"])):
                continue
            landing = base
        else:
            if not fnmatch.fnmatchcase(artifact, str(cfg.get("pattern") or "*")):
                continue
            if is_true(cfg.get("merge-multiple")):
                landing = base
            else:
                landing = f"{base}/{artifact}" if base else artifact
        dirs.append((index, landing))
    return dirs


def release_file_globs(step: dict) -> list[str]:
    """The `files` globs of a softprops/action-gh-release step, split on newlines and commas."""
    if RELEASE_ACTION not in str(step.get("uses", "")):
        return []
    files = str(with_of(step).get("files") or "")
    return [g.strip() for g in re.split(r"[\r\n,]", files) if g.strip()]


def glob_matches(glob: str, path: str) -> bool:
    """True when `glob` names `path`. `*`, `?` and `[...]` match within one path component.

    A glob this cannot read (`**`, negation, an absolute path) never matches, so it fails the
    check rather than passing it.
    """
    g = norm_path(glob)
    if not g or g.startswith(("!", "/")):
        return False
    g_parts = g.split("/")
    p_parts = path.split("/")
    if "**" in g or len(g_parts) != len(p_parts):
        return False
    return all(fnmatch.fnmatchcase(p, gp) for p, gp in zip(p_parts, g_parts))


def attaches_from(job: dict, after: int, directory: str) -> bool:
    """True when a release step after step `after` has `files` globs that match both a wheel
    and an sdist in `directory`."""
    for step in steps_of(job)[after + 1 :]:
        globs = release_file_globs(step)
        hits = []
        for probe in SDK_PROBES:
            target = f"{directory}/{probe}" if directory else probe
            hits.append(any(glob_matches(g, target) for g in globs))
        if all(hits):
            return True
    return False


def sdk_feeders(
    jobs: dict[str, dict], release_job: str
) -> tuple[list[str], list[tuple[str, list[str]]]]:
    """SDK artifacts the Release job downloads, split by whether a release step attaches them.

    Returns `job (artifact)` entries for needed jobs whose SDK artifact is downloaded and then
    matched by a later release step's `files`, and `(entry, directories)` for SDK artifacts that
    are downloaded but that no later release step attaches.
    """
    release = jobs[release_job]
    found = []
    unattached = []
    for need in needs_of(release):
        job = jobs.get(need)
        if job is None or not builds_python_sdk(job):
            continue
        for name in sdk_artifact_names(job):
            downloads = sdk_download_dirs(release, name)
            if not downloads:
                continue
            entry = f"{need} (artifact {name})"
            if any(attaches_from(release, index, d) for index, d in downloads):
                found.append(entry)
            else:
                unattached.append((entry, [d or "." for _, d in downloads]))
    return found, unattached


def main(argv: list[str]) -> int:
    workflows_dir = pathlib.Path(argv[1]) if len(argv) > 1 else pathlib.Path(".github/workflows")
    files = sorted(list(workflows_dir.glob("*.yml")) + list(workflows_dir.glob("*.yaml")))
    if not files:
        print(f"ERROR: no workflow files found in {workflows_dir}", file=sys.stderr)
        return 2

    owners: dict[str, tuple[dict[str, dict], list[str]]] = {}
    for wf in files:
        jobs = load_jobs(wf)
        rel_jobs = release_jobs(jobs)
        if rel_jobs:
            owners[wf.name] = (jobs, rel_jobs)

    if len(owners) > 1:
        print(
            "ERROR: GitHub Release assets can be created or uploaded by multiple workflows: "
            + ", ".join(sorted(owners)),
            file=sys.stderr,
        )
        return 1
    if not owners:
        print(f"ERROR: no workflow in {workflows_dir} creates the GitHub Release", file=sys.stderr)
        return 1

    wf_name, (jobs, rel_jobs) = next(iter(owners.items()))
    failed = False
    for rel_job in rel_jobs:
        feeders, unattached = sdk_feeders(jobs, rel_job)
        if not feeders and unattached:
            for entry, dirs in unattached:
                print(
                    f"ERROR: {wf_name} job {rel_job} downloads the Python SDK from job {entry} "
                    f"to {', '.join(dirs)} but no later {RELEASE_ACTION} step has a files glob "
                    "that matches its wheel and sdist there",
                    file=sys.stderr,
                )
            failed = True
            continue
        if not feeders:
            print(
                f"ERROR: {wf_name} job {rel_job} creates the GitHub Release but does not attach "
                f"the Python SDK: no job in its needs builds {SDK_DIR} and uploads {SDK_DIST} "
                "as an artifact it downloads",
                file=sys.stderr,
            )
            failed = True
            continue
        print(f"OK: GitHub Release assets -> {wf_name} job {rel_job}")
        for feeder in feeders:
            print(f"OK: Python SDK wheel & sdist -> {wf_name} job {feeder}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
