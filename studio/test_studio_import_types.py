#!/usr/bin/env python3
"""Static guard for Studio JSON/NDJSON import of container columns (TRA-308).

The JSON-array and NDJSON branches of the Tables & Import importer must build each SQL literal from
the target column type: an unquoted `[...]` literal for `Array` and `Tuple` columns and a `map(...)`
literal for `Map` columns, never the quoted JSON text that the server would store as a string. The
browser and live-server behaviour is covered by studio/tests_js/test_studio_import_types.mjs; this
stdlib check runs in CI with the other studio tests and pins the literal shapes in studio/index.html.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

INDEX_HTML = Path(__file__).resolve().parent / "index.html"


def function_body(src: str, name: str) -> str:
    """Return the source of a top-level Studio function `  function name(...) { ... }`.

    The script body is one IIFE indented by two spaces, so a function declared on a line that starts
    with two spaces ends at the first following line that is exactly `  }`.
    """
    m = re.search(r"^  (?:async )?function " + re.escape(name) + r"\(", src, re.M)
    if m is None:
        raise AssertionError(f"top-level function {name} not found in index.html")
    end = src.find("\n  }\n", m.end())
    if end < 0:
        raise AssertionError(f"end of function {name} not found in index.html")
    return src[m.start() : end + len("\n  }")]


QUOTED_JSON_FALLBACK = "return \"'\" + stringifyJsonLossless(v)"


class TestStudioImportContainerLiterals(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = INDEX_HTML.read_text(encoding="utf-8")
        cls.lit = function_body(cls.src, "sqlLitForType")

    def test_array_and_tuple_cells_become_unquoted_array_literals(self) -> None:
        lit = self.lit
        block = lit.index("if (Array.isArray(v)) {")
        fallback = lit.index(QUOTED_JSON_FALLBACK, block)
        array_branch = lit.index(r"if (/^Array\(/i.test(base)) {", block)
        tuple_branch = lit.index(r"if (/^Tuple\(/i.test(base)) {", block)
        # Both branches are taken before the quoted-JSON fallback for other column types.
        self.assertLess(array_branch, fallback)
        self.assertLess(tuple_branch, fallback)
        # Elements are rendered recursively with the element type and joined inside `[ ... ]`.
        self.assertIn(
            "return '[' + v.map((e) => sqlLitForType(e, inner)).join(', ') + ']';",
            lit[array_branch:fallback],
        )
        self.assertIn(
            "return '[' + v.map((e, idx) => sqlLitForType(e, elems[idx] || '')).join(', ') + ']';",
            lit[tuple_branch:fallback],
        )

    def test_map_cells_become_map_literals(self) -> None:
        lit = self.lit
        block = lit.index("if (typeof v === 'object') {")
        fallback = lit.index(QUOTED_JSON_FALLBACK, block)
        map_branch = lit.index(r"if (/^Map\(/i.test(base)) {", block)
        self.assertLess(map_branch, fallback)
        self.assertIn("return 'map(' + args.join(', ') + ')';", lit[map_branch:fallback])

    def test_import_uses_column_types_and_never_quotes_every_object(self) -> None:
        # Column types come from DESCRIBE (ensureColumns) and pick the literal for every cell.
        self.assertIn("const tableCols = await ensureColumns(tbl);", self.src)
        self.assertRegex(self.src, r"sqlLitForType\(\w+, typeByCol\.get\(\w+\)")
        # The old importer turned every object-valued cell into a quoted string.
        self.assertNotIn("typeof v === 'object' ? JSON.stringify(v) : v", self.src)


if __name__ == "__main__":
    unittest.main()
