#!/usr/bin/env python3
"""Enforce standard codebase hygiene across src/, sdk/, docs/, and scripts/.

Checks:
1. No internal issue tracker IDs across src/, sdk/, docs/, and scripts/.
2. No dbg!(), todo!(), or unimplemented!() macros in non-test src/.
3. No decorative emojis in src/ Rust comments or non-test string literals.

Exit 0 when clean, 1 on any violation.
"""

from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]

TICKET_RE = re.compile(r"\b(?:TRA|TH|OME)-\d+\b")
DEBUG_MACRO_RE = re.compile(r"\b(?:dbg|todo|unimplemented)!\s*[\(\[\{]")
EMOJI_RE = re.compile(r"[\U0001F300-\U0001FAFF\u2600-\u27BF]")

TEST_ONLY_FILES = {
    "src/engine/maintenance/tests.rs",
    "src/engine/media_track_tests.rs",
    "src/engine/scrub_parity_tests.rs",
    "src/query/executor/policy_comparisons.rs",
    "src/query/executor/map_subscript_binding.rs",
    "src/query/executor/join_kernel_tests.rs",
    "src/storage/backup_online_copy_tests.rs",
    "src/storage/columnar_accel/tests.rs",
}

TEXT_SUFFIXES = {
    ".rs", ".py", ".ts", ".tsx", ".js", ".mjs", ".cjs", ".go", ".md",
    ".yml", ".yaml", ".toml", ".sh", ".json", ".c", ".h", ".cpp", ".hpp",
    ".swift", ".kt", ".java", ".txt",
}

RUST_TOKEN_RE = re.compile(
    r"(?P<lcmt>//[^\n]*)"
    r"|(?P<bcmt_open>/\*)"
    r"|(?P<rstr>(?<![A-Za-z0-9_])[bc]?r(?P<rhash>#*)\")"
    r"|(?P<str>\"(?:\\[\s\S]|[^\"\\])*\")"
    r"|(?P<chr>'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|.)|[^'\\\n])')"
    r"|(?P<cfgtest>#\[\s*cfg\s*\(\s*(?:test|all\s*\(\s*test\b[^)]*\))\s*\)\s*\])"
    r"|(?P<attr>#!?\s*\[(?:[^\]\"]|\"(?:\\[\s\S]|[^\"\\])*\")*\])"
    r"|(?P<punct>[{}\(\)\[\];])"
    r"|(?P<nl>\n)"
)

SEMI_TERMINATED_DECL_RE = re.compile(r"\b(?:const|static|use|type)\b")
BLOCK_DECL_RE = re.compile(r"\b(?:fn|mod|struct|enum|trait|impl|union)\b")


def scan_rust_file(
    source: str,
    whole_file_test: bool,
) -> tuple[
    list[tuple[int, str]],
    list[tuple[int, str]],
    list[tuple[int, str]],
]:
    """Return (non_test_code, all_comments, non_test_strings).

    Uses a regex-driven Rust scanner so strings, raw strings (`r`/`br`/`cr`),
    escaped char literals (`'\\''`), attributes with inner brackets, line
    comments, and nested block comments never confuse brace depth or
    `#[cfg(test)]` / `#[cfg(all(test, ...))]` item tracking.
    """
    n = len(source)
    pos = 0
    line = 1
    brace_depth = 0
    paren_depth = 0
    sq_depth = 0
    cfg_test_pending = False
    test_item_start_depth: int | None = None
    test_item_brace_depth: int | None = None
    test_item_needs_body = False
    test_item_needs_semi = False
    pending_sig_chunks: list[str] = []

    non_test_code: dict[int, list[str]] = {}
    all_comments: dict[int, list[str]] = {}
    non_test_strings: dict[int, list[str]] = {}

    def in_test() -> bool:
        return (
            whole_file_test
            or cfg_test_pending
            or test_item_brace_depth is not None
            or test_item_needs_body
            or test_item_needs_semi
        )

    def clear_test_item() -> None:
        nonlocal cfg_test_pending, test_item_start_depth, test_item_brace_depth
        nonlocal test_item_needs_body, test_item_needs_semi
        cfg_test_pending = False
        test_item_start_depth = None
        test_item_brace_depth = None
        test_item_needs_body = False
        test_item_needs_semi = False
        pending_sig_chunks.clear()

    def record_gap(gap: str) -> None:
        nonlocal cfg_test_pending, test_item_needs_body, test_item_start_depth
        stripped = gap.strip()
        if not stripped:
            return
        if cfg_test_pending:
            test_item_needs_body = True
            test_item_start_depth = brace_depth
            cfg_test_pending = False
            pending_sig_chunks.append(stripped)
        elif test_item_needs_body and test_item_brace_depth is None:
            pending_sig_chunks.append(stripped)
        if not in_test():
            non_test_code.setdefault(line, []).append(gap)

    while pos < n:
        m = RUST_TOKEN_RE.search(source, pos)
        if not m:
            record_gap(source[pos:])
            break

        if m.start() > pos:
            record_gap(source[pos:m.start()])

        kind = m.lastgroup
        tok = m.group(0)
        pos = m.end()

        if kind == "nl":
            line += 1
            continue

        if kind == "lcmt":
            all_comments.setdefault(line, []).append(tok)
            continue

        if kind == "bcmt_open":
            depth = 1
            seg_start = pos - 2
            seg_line = line
            while pos < n and depth > 0:
                if source[pos] == "/" and pos + 1 < n and source[pos + 1] == "*":
                    depth += 1
                    pos += 2
                elif source[pos] == "*" and pos + 1 < n and source[pos + 1] == "/":
                    depth -= 1
                    pos += 2
                else:
                    if source[pos] == "\n":
                        seg = source[seg_start:pos]
                        all_comments.setdefault(seg_line, []).append(seg)
                        line += 1
                        seg_line = line
                        seg_start = pos + 1
                    pos += 1
            seg = source[seg_start:pos]
            all_comments.setdefault(seg_line, []).append(seg)
            continue

        if kind == "rstr":
            end_marker = '"' + m.group("rhash")
            end_pos = source.find(end_marker, pos)
            end_idx = n if end_pos == -1 else end_pos + len(end_marker)
            raw_body = source[pos:end_idx - len(end_marker)] if end_pos != -1 else source[pos:end_idx]
            if not in_test():
                for offset, seg_line in enumerate(raw_body.splitlines()):
                    if seg_line:
                        non_test_strings.setdefault(line + offset, []).append(seg_line)
            line += source.count("\n", pos, end_idx)
            pos = end_idx
            continue

        if kind == "str":
            if not in_test():
                inner = tok[1:-1]
                for offset, seg_line in enumerate(inner.splitlines()):
                    if seg_line:
                        non_test_strings.setdefault(line + offset, []).append(seg_line)
            line += tok.count("\n")
            continue

        if kind == "chr":
            continue

        if kind == "cfgtest":
            if not (test_item_brace_depth is not None or test_item_needs_semi):
                cfg_test_pending = True
                test_item_start_depth = brace_depth
                pending_sig_chunks.clear()
            continue

        if kind == "attr":
            line += tok.count("\n")
            if not in_test():
                non_test_code.setdefault(line, []).append(tok)
            continue

        if kind == "punct":
            was_in_test = in_test()
            if tok == "{":
                if cfg_test_pending:
                    cfg_test_pending = False
                    test_item_brace_depth = brace_depth
                    test_item_needs_body = False
                elif test_item_needs_body and test_item_brace_depth is None:
                    sig_text = " ".join(pending_sig_chunks)
                    if SEMI_TERMINATED_DECL_RE.search(sig_text) and not BLOCK_DECL_RE.search(sig_text):
                        test_item_needs_semi = True
                        test_item_needs_body = False
                    else:
                        test_item_brace_depth = brace_depth
                        test_item_needs_body = False
                brace_depth += 1
            elif tok == "}":
                brace_depth = max(0, brace_depth - 1)
                if test_item_brace_depth is not None and brace_depth == test_item_brace_depth:
                    clear_test_item()
            elif tok == "(":
                paren_depth += 1
            elif tok == ")":
                paren_depth = max(0, paren_depth - 1)
            elif tok == "[":
                sq_depth += 1
            elif tok == "]":
                sq_depth = max(0, sq_depth - 1)
            elif tok == ";":
                if paren_depth == 0 and sq_depth == 0:
                    if test_item_needs_semi and brace_depth == test_item_start_depth:
                        clear_test_item()
                    elif cfg_test_pending or (test_item_needs_body and test_item_brace_depth is None):
                        clear_test_item()
            if not was_in_test and not in_test():
                non_test_code.setdefault(line, []).append(tok)
            continue

    return (
        [(ln, " ".join(parts)) for ln, parts in sorted(non_test_code.items())],
        [(ln, " ".join(parts)) for ln, parts in sorted(all_comments.items())],
        [(ln, " ".join(parts)) for ln, parts in sorted(non_test_strings.items())],
    )


def check_tickets_in_dir(root_dir: pathlib.Path, violations: list[str]) -> None:
    if not root_dir.exists():
        return
    for path in sorted(root_dir.rglob("*")):
        if not path.is_file() or path.name.startswith("._") or path.suffix not in TEXT_SUFFIXES:
            continue
        rel = path.relative_to(ROOT).as_posix()
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for lineno, line in enumerate(text.splitlines(), 1):
            if m := TICKET_RE.search(line):
                violations.append(f"{rel}:{lineno}: internal-ticket-id ({m.group(0)}): {line.strip()[:100]}")


def check_src_rust(violations: list[str]) -> None:
    src_dir = ROOT / "src"
    for path in sorted(src_dir.rglob("*.rs")):
        if path.name.startswith("._"):
            continue
        rel = path.relative_to(ROOT).as_posix()
        whole_test = rel in TEST_ONLY_FILES or rel.endswith("_tests.rs")
        source = path.read_text(encoding="utf-8")
        non_test_code, all_comments, non_test_strings = scan_rust_file(source, whole_test)

        for lineno, code in non_test_code:
            if m := DEBUG_MACRO_RE.search(code):
                violations.append(
                    f"{rel}:{lineno}: non-test-debug-macro ({m.group(0)}): {code.strip()[:100]}"
                )

        for lineno, lit in non_test_strings:
            if m := EMOJI_RE.search(lit):
                violations.append(
                    f"{rel}:{lineno}: non-test-string-emoji ({m.group(0)}): {lit.strip()[:100]}"
                )

        for lineno, cmt in all_comments:
            if m := EMOJI_RE.search(cmt):
                violations.append(
                    f"{rel}:{lineno}: src-comment-emoji ({m.group(0)}): {cmt.strip()[:100]}"
                )


def main() -> int:
    violations: list[str] = []
    for rel_dir in ("src", "sdk", "docs", "scripts"):
        check_tickets_in_dir(ROOT / rel_dir, violations)
    check_src_rust(violations)

    if violations:
        for v in violations[:200]:
            print(v, file=sys.stderr)
        if len(violations) > 200:
            print(f"... and {len(violations) - 200} more violations", file=sys.stderr)
        print(f"FAILED: {len(violations)} code hygiene violation(s) found.", file=sys.stderr)
        return 1
    print("OK: code hygiene gate passed (0 violations).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
