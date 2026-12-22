#!/usr/bin/env python3
"""Unit tests for scripts/render_homebrew_formula.py."""

from __future__ import annotations

import pathlib
import re
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import render_homebrew_formula as rhf  # noqa: E402

MAC_ARM_SHA = "a" * 64
LINUX_ARM_SHA = "b" * 64
LINUX_AMD64_SHA = "c" * 64

SAMPLE_SUMS = "\n".join(
    [
        f"{MAC_ARM_SHA}  trajectdb-v1.13.0-darwin-arm64.tar.gz",
        f"{LINUX_ARM_SHA}  trajectdb-v1.13.0-linux-arm64.tar.gz",
        f"{LINUX_AMD64_SHA}  trajectdb-v1.13.0-linux-amd64.tar.gz",
        f"{'d' * 64}  trajectdb-v1.13.0-windows-amd64.zip",
    ]
)


def _extract_block(formula: str, header: str) -> str:
    m = re.search(rf"^\s*{re.escape(header)} do\n(.*?)^\s*end$", formula, re.M | re.S)
    if not m:
        raise AssertionError(f"Block {header!r} not found in formula:\n{formula}")
    return m.group(1)


class RenderHomebrewFormulaTests(unittest.TestCase):
    def test_renders_all_platforms_exact_urls_and_block_placement(self) -> None:
        sums = rhf.parse_sha256sums(SAMPLE_SUMS)
        formula = rhf.render_formula("v1.13.0", "future-agi/trajectdb", sums)
        base = "https://github.com/future-agi/trajectdb/releases/download/v1.13.0"

        self.assertIn('version "1.13.0"', formula)
        self.assertIn('assert_equal "trajectdb 1.13.0"', formula)
        self.assertNotIn("windows-amd64", formula)

        macos_block = _extract_block(formula, "on_macos")
        self.assertIn("depends_on arch: :arm64", macos_block)
        self.assertIn(f'url "{base}/trajectdb-v1.13.0-darwin-arm64.tar.gz"', macos_block)
        self.assertIn(f'sha256 "{MAC_ARM_SHA}"', macos_block)
        self.assertNotIn(LINUX_ARM_SHA, macos_block)
        self.assertNotIn(LINUX_AMD64_SHA, macos_block)

        linux_idx = formula.index("  on_linux do\n")
        linux_end = formula.index("\n  def install\n", linux_idx)
        linux_section = formula[linux_idx:linux_end]

        linux_arm_block = _extract_block(linux_section, "on_arm")
        self.assertIn(f'url "{base}/trajectdb-v1.13.0-linux-arm64.tar.gz"', linux_arm_block)
        self.assertIn(f'sha256 "{LINUX_ARM_SHA}"', linux_arm_block)
        self.assertNotIn(MAC_ARM_SHA, linux_arm_block)
        self.assertNotIn(LINUX_AMD64_SHA, linux_arm_block)

        linux_intel_block = _extract_block(linux_section, "on_intel")
        self.assertIn(f'url "{base}/trajectdb-v1.13.0-linux-amd64.tar.gz"', linux_intel_block)
        self.assertIn(f'sha256 "{LINUX_AMD64_SHA}"', linux_intel_block)
        self.assertNotIn(MAC_ARM_SHA, linux_intel_block)
        self.assertNotIn(LINUX_ARM_SHA, linux_intel_block)

    def test_rejects_missing_platform(self) -> None:
        sums = rhf.parse_sha256sums(f"{MAC_ARM_SHA}  trajectdb-v1.13.0-darwin-arm64.tar.gz\n")
        with self.assertRaisesRegex(ValueError, "Missing trajectdb-v1.13.0-linux-arm64.tar.gz"):
            rhf.render_formula("v1.13.0", "future-agi/trajectdb", sums)

    def test_rejects_conflicting_checksums(self) -> None:
        bad = f"{MAC_ARM_SHA}  trajectdb-v1.13.0-darwin-arm64.tar.gz\n{'f' * 64}  trajectdb-v1.13.0-darwin-arm64.tar.gz\n"
        with self.assertRaisesRegex(ValueError, "Conflicting SHA-256"):
            rhf.parse_sha256sums(bad)

    def test_rejects_invalid_and_injection_shaped_tags_non_vacuously(self) -> None:
        # Provide matching archive entries for each rejected tag so the lookup would succeed
        # if the tag regex validator were removed.
        for bad_tag in (
            "1.13.0",
            'v1.13.0"#{x}',
            'v1.13.0"\nputs 1',
            "v1.13.0/extra",
        ):
            matching_sums = {
                f"trajectdb-{bad_tag}-{plat}.tar.gz": MAC_ARM_SHA
                for plat in rhf.REQUIRED_PLATFORMS
            }
            with self.subTest(bad_tag=bad_tag):
                with self.assertRaisesRegex(ValueError, "Expected release tag"):
                    rhf.render_formula(bad_tag, "future-agi/trajectdb", matching_sums)

    def test_rejects_invalid_and_injection_shaped_repos(self) -> None:
        sums = rhf.parse_sha256sums(SAMPLE_SUMS)
        for bad_repo in (
            "bad/repo/extra",
            "no-slash",
            'future-agi/trajectdb"#{x}',
            'future-agi/trajectdb\nputs 1',
        ):
            with self.subTest(bad_repo=bad_repo):
                with self.assertRaisesRegex(ValueError, "Expected GitHub repo"):
                    rhf.render_formula("v1.13.0", bad_repo, sums)

    def test_cli_writes_output_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sums_file = pathlib.Path(td) / "SHA256SUMS.txt"
            out_file = pathlib.Path(td) / "trajectdb.rb"
            sums_file.write_text(SAMPLE_SUMS + "\n", encoding="utf-8")
            rc = rhf.main(["--version", "1.13.0", "--sha256sums", str(sums_file), "--out", str(out_file)])
            self.assertEqual(rc, 0)
            self.assertIn('version "1.13.0"', out_file.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
