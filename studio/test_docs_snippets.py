"""Keep the README and getting-started pages registered with the first-run docs runner.

tests/e2e_docs_ci.rs runs scripts/check_docs_snippets.py in the CI
Rust suite, and the runner executes only the pages listed in its PAGES. CI also
runs ``python3 -m unittest discover -s studio``, which collects this module, so
dropping one of these pages from PAGES fails CI instead of silently leaving its
examples untested. See docs/project/doc-tests.md.
"""
import importlib.util
import pathlib
import unittest


REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
RUNNER = REPO_ROOT / "scripts" / "check_docs_snippets.py"
REQUIRED_PAGES = (
    "README.md",
    "docs/getting-started/installation.md",
    "docs/getting-started/quickstart.md",
    "docs/getting-started/authentication.md",
)


def load_runner():
    spec = importlib.util.spec_from_file_location("check_docs_snippets", RUNNER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FirstRunDocsTests(unittest.TestCase):
    def test_runner_covers_readme_and_getting_started(self) -> None:
        pages = set(load_runner().PAGES)
        for page in REQUIRED_PAGES:
            self.assertIn(page, pages, msg=f"{page} must stay in PAGES of {RUNNER.name}")
        for page in pages:
            self.assertTrue((REPO_ROOT / page).is_file(), msg=f"{page} is in PAGES but does not exist")


if __name__ == "__main__":
    unittest.main()
