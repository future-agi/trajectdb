#!/usr/bin/env python3
"""Verify GitHub URLs for trajectdb match mkdocs.yml repo_url owner and install.sh is not piped to sh.

A github.com or githubusercontent.com reference (including raw. and gist. hosts) fails the check
when its owner is not the mkdocs.yml repo_url owner and either
  * the repository is trajectdb, alone or with a `.` suffix such as `.git` (a repository name
    ends at the first character that is not a letter, digit, `_`, `-` or `.`), or
  * the owner is trajectdb, whatever the repository, including an owner-only link.
The scheme is optional, so `github.com/<owner>/trajectdb` and `git@github.com:<owner>/...`
count too. Owner names compare case-insensitively, as GitHub does.
"""

from __future__ import annotations

import pathlib
import re
import sys

REPO_URL_RE = re.compile(r"^repo_url:\s*https?://github\.com/([^/\s]+)/([^/\s]+)", re.MULTILINE)
# Any github.com or githubusercontent.com host (raw., gist., objects. ...), the owner, then an
# optional repository name.
GH_URL_RE = re.compile(
    r"(?<![A-Za-z0-9-])github(?:usercontent)?\.com[/:]([^/\s\"'()<>]+)(?:/([A-Za-z0-9_.-]+))?",
    re.IGNORECASE,
)
PROJECT = "trajectdb"
# The owner is trajectdb, possibly followed by prose punctuation such as `.`, `,` or `?tab=...`.
PROJECT_OWNER_RE = re.compile(PROJECT + r"(?![A-Za-z0-9_-])", re.IGNORECASE)
PIPE_SH_RE = re.compile(r"install\.sh\s*\|\s*sh(?:\s|$)")

SCAN_PATHS = [
    pathlib.Path("README.md"),
    pathlib.Path("docs"),
    pathlib.Path("deploy"),
    pathlib.Path("scripts"),
    pathlib.Path("studio"),
    pathlib.Path("Formula"),
]
DOC_SH_CHECK_PATHS = [
    pathlib.Path("README.md"),
    pathlib.Path("docs"),
]


def names_project_repo(repo: str | None) -> bool:
    """True for `trajectdb`, and for `trajectdb` with a `.` suffix such as `.git`."""
    if not repo:
        return False
    repo = repo.lower()
    return repo == PROJECT or repo.startswith(PROJECT + ".")


def names_wrong_owner(owner: str, repo: str | None, expected_owner: str) -> bool:
    if owner.lower() == expected_owner.lower():
        return False
    return bool(PROJECT_OWNER_RE.match(owner)) or names_project_repo(repo)


def iter_text_files(paths: list[pathlib.Path]):
    for root in paths:
        if root.is_file():
            yield root
        elif root.is_dir():
            for p in sorted(root.rglob("*")):
                if p.is_file():
                    yield p


def main() -> int:
    mkdocs_text = pathlib.Path("mkdocs.yml").read_text(encoding="utf-8")
    m = REPO_URL_RE.search(mkdocs_text)
    if not m:
        print("ERROR: could not parse repo_url from mkdocs.yml", file=sys.stderr)
        return 2
    expected_owner = m.group(1)

    errors: list[str] = []
    for path in iter_text_files(SCAN_PATHS):
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for lineno, line in enumerate(text.splitlines(), 1):
            for match in GH_URL_RE.finditer(line):
                owner, repo = match.group(1), match.group(2)
                if names_wrong_owner(owner, repo, expected_owner):
                    errors.append(
                        f"{path}:{lineno}: GitHub owner {owner!r} does not match {expected_owner!r}: {match.group(0)}"
                    )

    for path in iter_text_files(DOC_SH_CHECK_PATHS):
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for lineno, line in enumerate(text.splitlines(), 1):
            if PIPE_SH_RE.search(line):
                errors.append(f"{path}:{lineno}: install.sh piped to sh instead of bash: {line.strip()}")

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    print(f"OK: all trajectdb GitHub URLs match owner {expected_owner!r} and no docs pipe install.sh to sh")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
