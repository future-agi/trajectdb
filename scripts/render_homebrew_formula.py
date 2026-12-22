#!/usr/bin/env python3
"""Render a prebuilt-binary Homebrew formula for future-agi/homebrew-tap from SHA256SUMS.txt.

Usage:
    python3 scripts/render_homebrew_formula.py --version v1.13.0 --sha256sums SHA256SUMS.txt \
      --out Formula/trajectdb.rb
"""

from __future__ import annotations

import argparse
import pathlib
import re
import sys

REQUIRED_PLATFORMS = (
    "darwin-arm64",
    "linux-arm64",
    "linux-amd64",
)


def parse_sha256sums(text: str) -> dict[str, str]:
    sums: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        m = re.match(r"^([0-9a-fA-F]{64})\s+\*?(\S+)$", line)
        if not m:
            continue
        digest = m.group(1).lower()
        name = m.group(2)
        if name in sums and sums[name] != digest:
            raise ValueError(f"Conflicting SHA-256 entries for {name}")
        sums[name] = digest
    return sums


def render_formula(tag: str, repo: str, sums: dict[str, str]) -> str:
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+([\-+][A-Za-z0-9._-]+)?", tag):
        raise ValueError(f"Expected release tag vX.Y.Z, got {tag!r}")
    if not re.fullmatch(r"[A-Za-z0-9._-]+/[A-Za-z0-9._-]+", repo):
        raise ValueError(f"Expected GitHub repo owner/name, got {repo!r}")
    version = tag[1:]
    resolved: dict[str, tuple[str, str]] = {}
    for plat in REQUIRED_PLATFORMS:
        archive = f"trajectdb-{tag}-{plat}.tar.gz"
        sha = sums.get(archive)
        if not sha:
            raise ValueError(f"Missing {archive} in SHA256SUMS.txt")
        url = f"https://github.com/{repo}/releases/download/{tag}/{archive}"
        resolved[plat] = (url, sha)

    mac_arm_url, mac_arm_sha = resolved["darwin-arm64"]
    lin_arm_url, lin_arm_sha = resolved["linux-arm64"]
    lin_x64_url, lin_x64_sha = resolved["linux-amd64"]

    return f'''class Trajectdb < Formula
  desc "Single-binary Rust database for AI agent trajectories, OLAP, search & vector"
  homepage "https://future-agi.github.io/trajectdb/"
  version "{version}"
  license "Apache-2.0"

  on_macos do
    depends_on arch: :arm64
    url "{mac_arm_url}"
    sha256 "{mac_arm_sha}"
  end

  on_linux do
    on_arm do
      url "{lin_arm_url}"
      sha256 "{lin_arm_sha}"
    end
    on_intel do
      url "{lin_x64_url}"
      sha256 "{lin_x64_sha}"
    end
  end

  def install
    bin.install "trajectdb"
  end

  def caveats
    <<~EOS
      Quick start (pre-seeded demo + Observatory Web UI on http://127.0.0.1:4318/ui):
        trajectdb quickstart

      Full multi-protocol server (HTTP :4318, OTLP/Flight gRPC :4317, PGwire :5432, ClickHouse TCP :9000):
        trajectdb serve --data ./tdb_data --bind 127.0.0.1:4318 --grpc-bind 127.0.0.1:4317 --pg-bind 127.0.0.1:5432 --clickhouse-tcp-port 9000
    EOS
  end

  test do
    assert_equal "trajectdb {version}", shell_output("#{{bin}}/trajectdb --version").strip
  end
end
'''


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--version", required=True, help="Release tag (e.g. v1.13.0)")
    ap.add_argument("--repo", default="future-agi/trajectdb", help="GitHub owner/repo")
    ap.add_argument("--sha256sums", type=pathlib.Path, required=True, help="Path to SHA256SUMS.txt")
    ap.add_argument("--out", type=pathlib.Path, help="Output .rb file (defaults to stdout)")
    args = ap.parse_args(argv)

    tag = args.version if args.version.startswith("v") else f"v{args.version}"
    sums = parse_sha256sums(args.sha256sums.read_text(encoding="utf-8"))
    formula = render_formula(tag, args.repo, sums)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(formula, encoding="utf-8")
    else:
        sys.stdout.write(formula)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
