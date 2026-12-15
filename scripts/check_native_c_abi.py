#!/usr/bin/env python3
"""Verify include/trajectdb.h C99 compilation, FFI symbol parity with src/ffi.rs, and optional shared library smoke execution."""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
FFI_RS = ROOT / "src" / "ffi.rs"
HEADER_H = ROOT / "include" / "trajectdb.h"

RUST_FFI_RE = re.compile(
    r"^\s*pub\s+(?:unsafe\s+)?extern\s+\"C\"\s+fn\s+(trajectdb_[a-zA-Z0-9_]+)\b",
    re.MULTILINE,
)
C_DECL_RE = re.compile(r"\b(trajectdb_[a-zA-Z0-9_]+)\s*\(")
BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
LINE_COMMENT_RE = re.compile(r"//[^\n]*")

SMOKE_C_SOURCE = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "trajectdb.h"

int main(void) {
  const char *ver = trajectdb_version();
  if (!ver || ver[0] == '\0') {
    fprintf(stderr, "trajectdb_version failed\n");
    return 1;
  }
  TrajectDbHandle *db = trajectdb_open(":memory:");
  if (!db) {
    fprintf(stderr, "trajectdb_open failed: %s\n", trajectdb_last_error());
    return 2;
  }
  char *ingested = trajectdb_ingest_spans_json(
      db, "[{\"trace_id\":\"aabbccddeeff00112233445566778899\",\"name\":\"c_abi_smoke\",\"kind\":\"LLM\"}]");
  if (!ingested || strstr(ingested, "\"ingested\":1") == NULL) {
    fprintf(stderr, "trajectdb_ingest_spans_json failed: %s\n", trajectdb_last_error());
    if (ingested) trajectdb_free_string(ingested);
    trajectdb_close(db);
    return 3;
  }
  trajectdb_free_string(ingested);

  char *queried = trajectdb_query_json(db, "SELECT COUNT(*) AS n FROM spans");
  if (!queried || strstr(queried, "\"rows\"") == NULL) {
    fprintf(stderr, "trajectdb_query_json failed: %s\n", trajectdb_last_error());
    if (queried) trajectdb_free_string(queried);
    trajectdb_close(db);
    return 4;
  }
  trajectdb_free_string(queried);

  char *stats = trajectdb_stats_json(db);
  if (!stats) {
    fprintf(stderr, "trajectdb_stats_json failed: %s\n", trajectdb_last_error());
    trajectdb_close(db);
    return 5;
  }
  trajectdb_free_string(stats);

  if (trajectdb_close(db) != 0) {
    fprintf(stderr, "trajectdb_close failed: %s\n", trajectdb_last_error());
    return 6;
  }
  printf("C_ABI_SMOKE_OK version=%s\n", ver);
  return 0;
}
"""


def extract_rust_ffi_exports(source: str) -> set[str]:
    """Return every public `extern "C"` `trajectdb_*` symbol defined in `src/ffi.rs`."""
    return set(RUST_FFI_RE.findall(source))


def extract_c_header_declarations(source: str) -> set[str]:
    """Return every `trajectdb_*` function declared in `include/trajectdb.h`, ignoring comments."""
    stripped = LINE_COMMENT_RE.sub("", BLOCK_COMMENT_RE.sub("", source))
    return set(C_DECL_RE.findall(stripped))


def check_parity(ffi_path: Path = FFI_RS, header_path: Path = HEADER_H) -> list[str]:
    """Verify exact 1-to-1 symbol parity between Rust FFI exports and C header declarations."""
    rust_syms = extract_rust_ffi_exports(ffi_path.read_text(encoding="utf-8"))
    header_syms = extract_c_header_declarations(header_path.read_text(encoding="utf-8"))
    errors: list[str] = []
    if not rust_syms:
        errors.append(f"No trajectdb_* exports found in {ffi_path}")
    missing_in_header = sorted(rust_syms - header_syms)
    extra_in_header = sorted(header_syms - rust_syms)
    if missing_in_header:
        errors.append(f"FFI exports missing from {header_path}: {missing_in_header}")
    if extra_in_header:
        errors.append(f"Header declarations missing from {ffi_path}: {extra_in_header}")
    return errors


def check_c99_syntax(header_path: Path = HEADER_H, cc: str = "cc") -> None:
    """Compile `include/trajectdb.h` in strict C99 mode with `-Wall -Wextra -Werror`."""
    subprocess.run(
        [cc, "-x", "c", "-std=c99", "-fsyntax-only", "-Wall", "-Wextra", "-Werror", str(header_path)],
        check=True,
    )


def run_linked_smoke(lib_dir: Path, header_path: Path = HEADER_H, cc: str = "cc") -> None:
    """Compile and execute a C99 smoke program against `libtrajectdb` inside `lib_dir`."""
    if not lib_dir.is_dir():
        raise FileNotFoundError(f"Native library directory does not exist: {lib_dir}")
    with tempfile.TemporaryDirectory(prefix="trajectdb-c-abi-") as tmp:
        tmp_path = Path(tmp)
        c_file = tmp_path / "smoke.c"
        exe_file = tmp_path / "smoke"
        c_file.write_text(SMOKE_C_SOURCE, encoding="utf-8")
        subprocess.run(
            [
                cc,
                "-std=c99",
                "-Wall",
                "-Wextra",
                "-Werror",
                f"-I{header_path.parent}",
                str(c_file),
                f"-L{lib_dir}",
                f"-Wl,-rpath,{lib_dir}",
                "-ltrajectdb",
                "-o",
                str(exe_file),
            ],
            check=True,
        )
        subprocess.run([str(exe_file)], check=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--link-lib", type=Path, help="Directory containing built libtrajectdb shared library.")
    parser.add_argument("--cc", default="cc", help="C compiler binary (default: cc).")
    args = parser.parse_args(argv)

    errors = check_parity()
    if errors:
        for err in errors:
            print(err, file=sys.stderr)
        return 1

    check_c99_syntax(cc=args.cc)
    if args.link_lib:
        run_linked_smoke(args.link_lib.resolve(), cc=args.cc)
    print(f"OK: include/trajectdb.h C99 check & FFI parity ({len(extract_rust_ffi_exports(FFI_RS.read_text()))} symbols)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
