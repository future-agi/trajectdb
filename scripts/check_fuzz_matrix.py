#!/usr/bin/env python3
"""Verify that the fuzz targets agree in all three places that name them.

1. fuzz/fuzz_targets/*.rs: the target sources.
2. The [[bin]] entries in fuzz/Cargo.toml: the names `cargo fuzz run <name>` builds.
3. matrix.target in .github/workflows/fuzz.yml: the targets the nightly job runs.

Every [[bin]] must be named after its own source file (path = "fuzz_targets/<name>.rs"), that
file must exist, no name may repeat, and the three name lists must be equal. Run it from the
repository root; paths are relative to the current directory.
"""

from __future__ import annotations

import pathlib
import re
import sys
import yaml

FUZZ_DIR = pathlib.Path("fuzz")
TARGETS_DIR = FUZZ_DIR / "fuzz_targets"
FUZZ_CARGO_TOML = FUZZ_DIR / "Cargo.toml"
WORKFLOW_PATH = pathlib.Path(".github/workflows/fuzz.yml")

# A [[bin]] table runs until the next line that opens a table, or the end of the file.
BIN_BLOCK_RE = re.compile(r"^\[\[bin\]\][ \t]*(?:#[^\n]*)?$(.*?)(?=^\[|\Z)", re.M | re.S)
NAME_RE = re.compile(r'^\s*name\s*=\s*"([^"]+)"\s*(?:#.*)?$', re.M)
PATH_RE = re.compile(r'^\s*path\s*=\s*"([^"]+)"\s*(?:#.*)?$', re.M)


def cargo_bins(errors: list[str]) -> list[str]:
    """Return the [[bin]] names in fuzz/Cargo.toml, recording every malformed entry."""
    text = FUZZ_CARGO_TOML.read_text(encoding="utf-8")
    names: list[str] = []
    for index, m in enumerate(BIN_BLOCK_RE.finditer(text), 1):
        block = m.group(1)
        name_m = NAME_RE.search(block)
        path_m = PATH_RE.search(block)
        if not name_m:
            errors.append(f"{FUZZ_CARGO_TOML}: [[bin]] entry {index} has no name")
            continue
        name = name_m.group(1)
        names.append(name)
        expected = f"fuzz_targets/{name}.rs"
        if not path_m:
            errors.append(f"{FUZZ_CARGO_TOML}: [[bin]] {name!r} has no path; expected {expected!r}")
            continue
        path = pathlib.PurePosixPath(path_m.group(1))
        if path != pathlib.PurePosixPath(expected):
            errors.append(
                f"{FUZZ_CARGO_TOML}: [[bin]] {name!r} builds {str(path)!r}; "
                f"a target must be named after its file ({expected!r})"
            )
        if not (FUZZ_DIR / path).is_file():
            errors.append(f"{FUZZ_CARGO_TOML}: [[bin]] {name!r} path {str(path)!r} does not exist")
    for name in sorted({n for n in names if names.count(n) > 1}):
        errors.append(f"{FUZZ_CARGO_TOML}: [[bin]] {name!r} is listed more than once")
    if not names:
        errors.append(f"{FUZZ_CARGO_TOML}: no [[bin]] fuzz targets found")
    return names


def matrix_targets(errors: list[str]) -> list[str]:
    """Return matrix.target of the fuzz job in .github/workflows/fuzz.yml."""
    data = yaml.safe_load(WORKFLOW_PATH.read_text(encoding="utf-8"))
    try:
        targets = data["jobs"]["fuzz"]["strategy"]["matrix"]["target"]
    except (KeyError, TypeError):
        errors.append(f"{WORKFLOW_PATH}: jobs.fuzz.strategy.matrix.target not found")
        return []
    if not isinstance(targets, list) or not all(isinstance(t, str) for t in targets):
        errors.append(f"{WORKFLOW_PATH}: jobs.fuzz.strategy.matrix.target must be a list of names")
        return []
    return targets


def compare(
    errors: list[str],
    label: str,
    actual: list[str],
    reference_label: str,
    reference: list[str],
) -> None:
    """Record an error unless both lists hold the same names, each the same number of times."""
    if sorted(actual) != sorted(reference):
        missing = sorted(set(reference) - set(actual))
        extra = sorted(set(actual) - set(reference))
        duplicated = sorted({t for t in actual if actual.count(t) > 1})
        errors.append(
            f"{label} does not match {reference_label}: missing={missing} extra={extra} "
            f"duplicated={duplicated}"
        )


def main() -> int:
    errors: list[str] = []
    disk_targets = sorted(p.stem for p in TARGETS_DIR.glob("*.rs"))
    if not disk_targets:
        errors.append(f"{TARGETS_DIR}: no *.rs fuzz targets found")
    bins = cargo_bins(errors)
    matrix = matrix_targets(errors)

    compare(errors, f"{FUZZ_CARGO_TOML} [[bin]] names", bins, f"{TARGETS_DIR}/*.rs", disk_targets)
    compare(errors, f"{WORKFLOW_PATH} matrix", matrix, f"{FUZZ_CARGO_TOML} [[bin]] names", bins)

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    print(
        f"OK: fuzz.yml matrix, fuzz/Cargo.toml [[bin]] names and fuzz/fuzz_targets/*.rs "
        f"all list the same {len(disk_targets)} targets"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
