#!/usr/bin/env python3
"""Static guard for Studio integers above 2^53 (TRA-353, G-19).

Plain JSON.parse rounds integers outside +/-(2^53 - 1) and JSON.stringify throws on BigInt, so every
place where Studio parses server or import JSON, or serialises result rows, must use the lossless
helpers in studio/index.html. This stdlib check runs in CI with the other studio tests. The behaviour
is covered by studio/tests_js/test_studio_int64_precision.mjs (Node only, run in CI through
test_studio_node_js.py) and by the browser test studio/tests_js/test_studio_json_bigint.mjs (needs
Chrome; CI does not run it).
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

INDEX_HTML = Path(__file__).resolve().parent / "index.html"


def function_body(src: str, name: str) -> str:
    """Return the source of a top-level Studio function `  function name(...) { ... }`.

    The script body is one IIFE indented by two spaces, so a function declared on a line that starts
    with two spaces ends at the first following line that is exactly `  }`. Brace counting is not
    used because these functions contain quoted braces such as `s.startsWith('{')`.
    """
    m = re.search(r"^  (?:async )?function " + re.escape(name) + r"\(", src, re.M)
    if m is None:
        raise AssertionError(f"top-level function {name} not found in index.html")
    end = src.find("\n  }\n", m.end())
    if end < 0:
        raise AssertionError(f"end of function {name} not found in index.html")
    return src[m.start() : end + len("\n  }")]


class TestStudioLosslessJson(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = INDEX_HTML.read_text(encoding="utf-8")

    def test_helpers_exist(self) -> None:
        parse = function_body(self.src, "parseJsonLossless")
        self.assertIn("9007199254740991n", parse)
        self.assertIn("BigInt(", parse)
        stringify = function_body(self.src, "stringifyJsonLossless")
        self.assertIn("'bigint'", stringify)

    def test_server_and_import_json_is_parsed_losslessly(self) -> None:
        api_fetch = function_body(self.src, "apiFetch")
        self.assertIn("parseJsonLossless(text)", api_fetch)
        self.assertNotIn("JSON.parse", api_fetch)
        import_rows = function_body(self.src, "parseImportRows")
        self.assertIn("parseJsonLossless", import_rows)
        self.assertNotIn("JSON.parse", import_rows)

    def test_result_sinks_keep_bigint_digits(self) -> None:
        render = function_body(self.src, "renderResult")
        self.assertNotIn("JSON.stringify", render)
        self.assertIn("typeof v === 'bigint'", render)
        lit = function_body(self.src, "sqlLitForType")
        self.assertNotIn("JSON.stringify", lit)
        self.assertRegex(lit, r"typeof v === 'bigint'[^\n]*return v\.toString\(\)")
        # JSON export, CSV export and the row inspector serialise result rows.
        self.assertIn("downloadBlob('trajectdb_export.json', stringifyJsonLossless(objs, 2)", self.src)
        self.assertIn("q(stringifyJsonLossless(v))", self.src)
        self.assertIn("$('insp-pre').textContent = stringifyJsonLossless(obj, 2)", self.src)

    def test_ops_and_vector_views_keep_bigint_digits(self) -> None:
        # /api/v1/branches, /api/v1/alerts and rollups return nanosecond timestamps above 2^53,
        # which apiFetch hands back as BigInt; plain JSON.stringify throws on them.
        ops = function_body(self.src, "refreshOps")
        self.assertNotIn("JSON.stringify", ops)
        self.assertIn("stringifyJsonLossless(list, 2)", ops)
        self.assertIn("stringifyJsonLossless(al.value, 2)", ops)
        self.assertIn("stringifyJsonLossless(rl.status === 'fulfilled' ? rl.value", ops)
        self.assertIn("stringifyJsonLossless(lk.status === 'fulfilled' ? lk.value", ops)
        # Vector search results print object cells the same way.
        self.assertIn("typeof v === 'object' && v !== null ? stringifyJsonLossless(v)", self.src)


if __name__ == "__main__":
    unittest.main()
