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
            "    let icon = \"\U0001f680\";\n"
            "    dbg!(a);\n"
            "}\n"
        )
        ntc, allm, nts = h.scan_rust_file(src, False)
        self.assertTrue(any("Comment after escaped quotes" in t for _, t in allm))
        self.assertTrue(any(h.EMOJI_RE.search(t) for _, t in nts))
        self.assertTrue(any(h.DEBUG_MACRO_RE.search(t) for _, t in ntc))
        self.assertTrue(any("let a =" in t for _, t in ntc))

    def test_attr_with_inner_brackets_and_cfg_all_test(self):
        src = (
            '#[doc = "items[0]"]\n'
            "fn prod_ok() {}\n"
            "#[cfg(all(test, unix))]\n"
            "mod unix_tests {\n"
            "    const ICON: &str = \"\U0001f680\";\n"
            "    fn helper() { todo!(); }\n"
            "}\n"
            "#[cfg(test)]\n"
            "const TEST_BLOCK_CONST: i32 = {\n"
            "    let v = 1;\n"
            "    v\n"
            "};\n"
            "fn prod_after() {\n"
            "    unimplemented!(\"pending\");\n"
            "}\n"
        )
        ntc, _, nts = h.scan_rust_file(src, False)
        non_test_code_all = "\n".join(t for _, t in ntc)
        non_test_str_all = "\n".join(t for _, t in nts)
        self.assertIn("prod_ok", non_test_code_all)
        self.assertIn("prod_after", non_test_code_all)
        self.assertTrue(any(h.DEBUG_MACRO_RE.search(t) for _, t in ntc))
        self.assertNotIn("todo!", non_test_code_all)
        self.assertNotIn("TEST_BLOCK_CONST", non_test_code_all)
        self.assertFalse(h.EMOJI_RE.search(non_test_str_all))

    def test_ticket_debug_macro_and_emoji_patterns(self):
        for prefix in ("TRA", "TH", "OME"):
            self.assertIsNotNone(h.TICKET_RE.search(f"fix {prefix}-123"), prefix)
        for ok_text in ("SHA-256", "UTF-8", "EXTRA-12", "AUTH-9", "HOME-4", "TRA-abc"):
            self.assertIsNone(h.TICKET_RE.search(ok_text), ok_text)

        for bad_macro in ("dbg!(x)", "todo!()", "unimplemented!(\"x\")"):
            self.assertIsNotNone(h.DEBUG_MACRO_RE.search(bad_macro), bad_macro)
        for ok_macro in ("debug!(\"ok\")", "my_dbg!(x)", "todo_count"):
            self.assertIsNone(h.DEBUG_MACRO_RE.search(ok_macro), ok_macro)

        for emoji in ("\U0001f680", "\u2705"):
            self.assertIsNotNone(h.EMOJI_RE.search(emoji), emoji)
        for ok_str in ("plain ASCII text", "a -> b", "em-dash — ok"):
            self.assertIsNone(h.EMOJI_RE.search(ok_str), ok_str)


if __name__ == "__main__":
    unittest.main()
