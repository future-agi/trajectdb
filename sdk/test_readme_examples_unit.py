"""Unit checks for SDK README fence labels and test-block extraction."""

import unittest
from pathlib import Path

from sdk.test_readme_examples import example

SDK_ROOT = Path(__file__).resolve().parent
ALLOWED_MARKERS = {"<!-- test -->", "<!-- illustrative -->"}


class SdkReadmeExamplesUnitTest(unittest.TestCase):
    def test_every_sdk_readme_fence_is_labelled(self) -> None:
        for client in ("python", "typescript", "go"):
            readme = SDK_ROOT / client / "README.md"
            lines = readme.read_text(encoding="utf-8").splitlines()
            in_fence = False
            for idx, line in enumerate(lines):
                if line.startswith("```"):
                    if not in_fence:
                        in_fence = True
                        prev = lines[idx - 1].strip() if idx > 0 else ""
                        self.assertIn(
                            prev,
                            ALLOWED_MARKERS,
                            f"{readme.relative_to(SDK_ROOT.parent)}:{idx + 1} missing marker",
                        )
                    else:
                        in_fence = False

    def test_example_extracts_only_test_marked_blocks(self) -> None:
        py_code = example("python", "python")
        self.assertIn("TrajectClient", py_code)
        self.assertNotIn("trajectdb_dlpack", py_code)

        ts_code = example("typescript", "javascript")
        self.assertIn("TrajectClient", ts_code)

        go_code = example("go", "go")
        self.assertIn("NewClient", go_code)

    def test_python_readme_documents_http_and_embedded_prerequisites(self) -> None:
        readme = (SDK_ROOT / "python" / "README.md").read_text(encoding="utf-8")
        self.assertIn("python3 -m pip install ./sdk/python", readme)
        self.assertIn("TRAJECTDB_URL", readme)
        self.assertIn("TRAJECTDB_API_KEY", readme)
        self.assertIn("cargo build --locked --release --lib", readme)
        self.assertIn("TRAJECTDB_LIB_PATH", readme)
        self.assertIn("trajectdb.open()", readme)


if __name__ == "__main__":
    unittest.main()
