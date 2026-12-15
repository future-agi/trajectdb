"""Unit tests for the illustrative-statement check in check_docs_snippets.py.

The README showcase once carried rollup and residency statements in a grammar the parser
rejects (HTTP 400), in a block CI skipped because it was tagged illustrative. These tests need
only the standard library.
"""

from pathlib import Path
import tempfile
import unittest

import check_docs_snippets as snippets

ROOT = Path(__file__).resolve().parents[1]

TEST_BLOCK = """\
<!-- test -->
```bash
trajectdb query --url http://127.0.0.1:4318 \\
  "CREATE ROLLUP VIEW v BUCKET 1h GROUP BY model METRICS COUNT(*)"
trajectdb query --url http://127.0.0.1:4318 \\
  "SET GEO RESIDENCY POLICY 't' REGION 'eu-west-1' MODE STRICT"
```
"""


def page(illustrative_sql):
    return f"<!-- illustrative -->\n```sql\n{illustrative_sql}\n```\n\n{TEST_BLOCK}"


class IllustrativeStatementTests(unittest.TestCase):
    def commands(self, text):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "page.md"
            path.write_text(text, encoding="utf-8")
            return snippets.commands(path)

    def test_repository_pages_show_only_statements_their_tests_run(self):
        for name in snippets.PAGES:
            with self.subTest(page=name):
                self.assertTrue(snippets.commands(ROOT / name))

    def test_statements_matching_a_test_pass_across_lines_and_comments(self):
        self.commands(page(
            "-- a rollup\nCREATE ROLLUP VIEW v\n  BUCKET 1h GROUP BY model\n  METRICS COUNT(*);\n"
            "SELECT * FROM rollup('v');\n"
            "SET GEO RESIDENCY POLICY 't' REGION 'eu-west-1' MODE STRICT;\nVERIFY COMPLIANCE;"
        ))

    def test_rejected_rollup_grammar_fails(self):
        # The README.md showcase lines before this fix.
        with self.assertRaisesRegex(ValueError, "CREATE ROLLUP VIEW v GROUP BY model, bucket_ms"):
            self.commands(page(
                "CREATE ROLLUP VIEW v\n  GROUP BY model, bucket_ms(60000)\n  AGGREGATES COUNT(*);"
            ))

    def test_rejected_residency_grammar_fails(self):
        with self.assertRaisesRegex(ValueError, "SET GEO RESIDENCY POLICY FOR"):
            self.commands(page(
                "SET GEO RESIDENCY POLICY FOR 't' REGIONS ('eu-west-1', 'eu-central-1') STRICT;"
            ))


if __name__ == "__main__":
    unittest.main()
