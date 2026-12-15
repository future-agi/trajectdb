"""Unit and repository parity tests for scripts/check_native_c_abi.py."""

from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_native_c_abi as abi


class NativeCAbiTests(unittest.TestCase):
    def test_repository_header_matches_ffi_exports_and_compiles_c99(self):
        errors = abi.check_parity()
        self.assertEqual(errors, [])
        abi.check_c99_syntax()

    def test_detects_missing_and_extra_symbols(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ffi = root / "ffi.rs"
            hdr = root / "trajectdb.h"
            ffi.write_text(
                'pub extern "C" fn trajectdb_alpha() {}\n'
                'pub unsafe extern "C" fn trajectdb_beta() {}\n',
                encoding="utf-8",
            )
            hdr.write_text(
                "/* trajectdb_ignored_in_comment(void); */\n"
                "// trajectdb_also_ignored(void);\n"
                "void trajectdb_alpha(void);\n"
                "void trajectdb_gamma(void);\n",
                encoding="utf-8",
            )
            errors = abi.check_parity(ffi, hdr)
            self.assertEqual(len(errors), 2)
            self.assertIn("trajectdb_beta", errors[0])
            self.assertIn("trajectdb_gamma", errors[1])


if __name__ == "__main__":
    unittest.main()
