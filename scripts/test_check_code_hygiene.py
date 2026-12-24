#!/usr/bin/env python3
"""Unit tests for scripts/check_code_hygiene.py Rust lexer and pattern checks."""

from __future__ import annotations

import unittest

import check_code_hygiene as h


class CodeHygieneScannerTests(unittest.TestCase):
    def test_escaped_char_and_raw_c_string_do_not_desync(self):
        src = (
            "fn f() {\n"
            "    let a = '\\'';\n"
            "    let b = b'\\'';\n"
            "    let c = '\\u{27}';\n"
            "    let s = cr#\"hello \"world\"\"#;\n"
            "    // Comment after escaped quotes and raw C-string\n"
            "    let bad_tag = \"(" + "RT" + "3-12)\";\n"
            "}\n"
        )
        ntc, ntm, allm, nts = h.scan_rust_file(src, False)
        self.assertTrue(any("Comment after escaped quotes" in t for _, t in allm))
        self.assertTrue(any("Comment after escaped quotes" in t for _, t in ntm))
        self.assertTrue(any(h.AUDIT_TAG_RE.search(t) for _, t in nts))
        self.assertTrue(any("let a =" in t for _, t in ntc))

    def test_attr_with_inner_brackets_and_cfg_all_test(self):
        src = (
            '#[doc = "items[0]"]\n'
            "fn prod_ok() {}\n"
            "#[cfg(all(test, unix))]\n"
            "mod unix_tests {\n"
            "    const X: &str = \"" + "Click" + "Bench\";\n"
            "}\n"
            "#[cfg(test)]\n"
            "const TEST_BLOCK_CONST: i32 = {\n"
            "    let v = 1;\n"
            "    v\n"
            "};\n"
            "fn prod_after() {\n"
            "    let _ = 42;\n"
            "}\n"
        )
        ntc, _, _, nts = h.scan_rust_file(src, False)
        non_test_code_all = "\n".join(t for _, t in ntc)
        non_test_str_all = "\n".join(t for _, t in nts)
        self.assertIn("prod_ok", non_test_code_all)
        self.assertIn("prod_after", non_test_code_all)
        self.assertNotIn("TEST_BLOCK_CONST", non_test_code_all)
        self.assertNotIn("Click" + "Bench", non_test_str_all)

    def test_quantile_notations_allowed_while_query_ids_and_audit_tags_caught(self):
        for ok_label in ("Q15", "Q16", "Q25", "Q31", "Q50", "Q75", "Q90", "Q95", "Q99"):
            self.assertIsNone(h.BENCH_QUERY_ID_RE.search(ok_label), ok_label)
        for bad_id in ("Q01", "Q28", "Q39", "Q28RadixRow", "Q16OracleKey", "q28_filter_opt", "q01_fast"):
            self.assertIsNotNone(h.BENCH_QUERY_ID_RE.search(bad_id), bad_id)
        for bad_tag in (
            "[" + "RT" + "5-P0-1]",
            "(" + "RT" + "3-12)",
            "[" + "T0" + "-1]",
            "[" + "T2I" + "-4]",
        ):
            self.assertIsNotNone(h.AUDIT_TAG_RE.search(bad_tag), bad_tag)


if __name__ == "__main__":
    unittest.main()
