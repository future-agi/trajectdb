#!/usr/bin/env python3
"""The brand generator's tests.svg must be the canonical badge render.

scripts/check_docs_site.py requires docs/assets/metrics/tests.svg to equal
metric_badges.render_test_badge(). scripts/generate_brand_assets.py writes
tests.svg by default (write_initial_metric_badges), so its output must be that
same render. The scheduled workflow .github/workflows/metrics-badges.yml writes
tests.svg by running scripts/metric_badges.py and has no writer of its own;
tests/tra143_metric_badge_writers.rs checks that workflow file.

The Rust test tests/tra143_metric_badge_writers.rs runs this file in CI.
"""

import sys
import tempfile
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

try:
    import PIL  # noqa: F401
except ImportError:
    # The badge writers draw nothing, so a stub stands in for Pillow, which the
    # generator imports at module level and the CI test job does not install.
    _pil = types.ModuleType("PIL")
    for _name in ("Image", "ImageDraw", "ImageFont"):
        _sub = types.ModuleType(f"PIL.{_name}")
        setattr(_pil, _name, _sub)
        sys.modules[f"PIL.{_name}"] = _sub
    sys.modules["PIL"] = _pil

import generate_brand_assets  # noqa: E402
import metric_badges  # noqa: E402


class BadgeWriterTests(unittest.TestCase):
    def test_brand_generator_tests_badge_equals_render_test_badge(self):
        with tempfile.TemporaryDirectory() as tmp:
            metrics = Path(tmp) / "metrics"
            written = generate_brand_assets.write_initial_metric_badges(metrics)
            tests_svg = metrics / "tests.svg"
            self.assertIn(tests_svg, written)
            self.assertEqual(
                tests_svg.read_text(encoding="utf-8"),
                metric_badges.render_test_badge(),
            )
            for name in ("downloads.svg", "docker-pulls.svg", "packages.svg"):
                self.assertIn(metrics / name, written)
                self.assertTrue((metrics / name).is_file(), name)

    def test_tests_badge_counts_ignored_tests_and_claims_no_pass_or_cves(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "tests").mkdir()
            (root / "src" / "lib.rs").write_text(
                "#[test]\nfn a() {}\n\n#[test]\n#[ignore]\nfn b() {}\n", encoding="utf-8"
            )
            (root / "tests" / "t.rs").write_text(
                "#[tokio::test]\nasync fn c() {}\n", encoding="utf-8"
            )
            badge = metric_badges.render_test_badge(root)
            self.assertIn("rust source: 3 test attributes", badge)
            for word in ("pass", "CVE", "Advisories"):
                self.assertNotIn(word, badge)


if __name__ == "__main__":
    unittest.main()
