#!/usr/bin/env python3
"""Enforce public codebase hygiene across src/, sdk/, docs/, and scripts/.

Checks:
1. No internal issue tracker IDs across src/, sdk/, docs/, and scripts/.
2. No benchmark suite names, benchmark query IDs, benchmark column names,
   internal audit tags, or promotional jargon in non-test src/.
3. No dbg!(), todo!(), or unimplemented!() macros in non-test src/.
4. No emojis, internal audit tags, or promotional shouting in src/ comments.

Exit 0 when clean, 1 on any violation.
"""

from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]

# Constructed via concatenation so this validator file itself never trips literal scans.
TICKET_RE = re.compile(r"\b(?:" + "TR" + "A|" + "T" + "H|" + "OM" + "E" + r")-\d+\b")

BENCH_SUITE_RE = re.compile(
    r"\b(?:"
    + "Click" + "Bench"
    + "|" + "JSON" + "Bench"
    + "|" + "Search" + "Bench"
    + "|" + "TPC-" + "H"
    + "|" + "TP" + "CH"
    + r")\b",
    re.IGNORECASE,
)

HYPE_RE = re.compile(
    r"(?:"
    + r"\b" + "SO" + "TA" + r"\b"
    + r"|" + "zero[- ]" + "hardcod"
    + r"|" + r"100%\s+general[- ]purpose"
    + r"|" + r"100%\s+math"
    + r"|" + r"\bIteration\s+\d+\b"
    + r"|" + r"\b16-Core\b"
    + r"|" + "frontier[- ]" + "lab"
    + r"|" + r"\b" + "blaz" + "ing" + r"\b"
    + r"|" + "ultra[- ]" + "fast"
    + r"|" + "god[- ]" + "tier"
    + r"|" + "world[- ]" + "class"
    + r"|" + "mega[- ]" + "batch"
    + r"|" + "super[- ]" + "train"
    + r")",
    re.IGNORECASE,
)

ZERO_SHOUT_RE = re.compile(r"\bZERO\s+[A-Z]{2,}")

AUDIT_TAG_RE = re.compile(
    r"(?:"
    + r"\[RT\d+[^\]]*\]"
    + r"|\[T0-[^\]]*\]"
    + r"|\b" + "red[- ]?" + "team" + r"\b"
    + r")",
    re.IGNORECASE,
)

BENCH_QUERY_ID_RE = re.compile(r"\bQ(?:0[0-9]|[1-9][0-9])\b")

BENCH_COL_RE = re.compile(
    r"\b(?:"
    + "TraficSource" + "ID"
    + "|" + "SearchEngine" + "ID"
    + "|" + "AdvEngine" + "ID"
    + "|" + "Search" + "Phrase"
    + "|" + "Resolution" + "Width"
    + "|" + "Watch" + "ID"
    + "|" + "Counter" + "ID"
    + "|" + "DontCount" + "Hits"
    + "|" + "MobilePhone" + "Model"
    + "|" + "Original" + "URL"
    + "|" + "URLCategory" + "ID"
    + "|" + "Referer" + "Categories"
    + "|" + "FUniq" + "ID"
    + "|" + "Good" + "Event"
    + "|" + "revenue" + "0"
    + r")\b|hits\.parquet"
)

DEBUG_MACRO_RE = re.compile(r"\b(?:dbg|todo|unimplemented)!\s*\(")
EMOJI_RE = re.compile(r"[\U0001F300-\U0001FAFF\u2600-\u27BF]")
BANG_SHOUT_RE = re.compile(r"!!")
INLINE_CODE_RE = re.compile(r"`[^`]*`")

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
    r"|(?P<rstr>(?<![A-Za-z0-9_])b?r(?P<rhash>#*)\")"
    r"|(?P<str>\"(?:\\[\s\S]|[^\"\\])*\")"
    r"|(?P<chr>'(?:\\[^'\n]+|[^'\\\n])')"
    r"|(?P<cfgtest>#\[\s*cfg\s*\(\s*test\s*\)\s*\])"
    r"|(?P<attr>#!\[[^\]]*\]|#\[[^\]]*\])"
    r"|(?P<punct>[{}\(\)\[\];])"
    r"|(?P<nl>\n)"
)


def scan_rust_file(source: str, whole_file_test: bool) -> tuple[list[tuple[int, str]], list[tuple[int, str]], list[tuple[int, str]]]:
    """Return (non_test_code_lines, non_test_comment_lines, all_comment_lines).

    Uses a regex-driven Rust scanner so strings, raw strings, char literals, line comments,
    and nested block comments never confuse brace depth or #[cfg(test)] item tracking.
    """
    n = len(source)
    pos = 0
    line = 1
    brace_depth = 0
    paren_depth = 0
    sq_depth = 0
    cfg_test_pending = False
    test_item_brace_depth: int | None = None
    test_item_needs_body = False

    non_test_code: dict[int, list[str]] = {}
    non_test_comments: dict[int, list[str]] = {}
    all_comments: dict[int, list[str]] = {}

    def in_test() -> bool:
        return whole_file_test or cfg_test_pending or test_item_brace_depth is not None or test_item_needs_body

    while pos < n:
        m = RUST_TOKEN_RE.search(source, pos)
        if not m:
            gap = source[pos:]
            if cfg_test_pending and gap.strip():
                test_item_needs_body = True
                cfg_test_pending = False
            if gap.strip() and not in_test():
                non_test_code.setdefault(line, []).append(gap)
            break

        if m.start() > pos:
            gap = source[pos:m.start()]
            if cfg_test_pending and gap.strip():
                test_item_needs_body = True
                cfg_test_pending = False
            if gap.strip() and not in_test():
                non_test_code.setdefault(line, []).append(gap)

        kind = m.lastgroup
        tok = m.group(0)
        pos = m.end()

        if kind == "nl":
            line += 1
            continue

        if kind == "lcmt":
            all_comments.setdefault(line, []).append(tok)
            if not in_test():
                non_test_comments.setdefault(line, []).append(tok)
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
                        if not in_test():
                            non_test_comments.setdefault(seg_line, []).append(seg)
                        line += 1
                        seg_line = line
                        seg_start = pos + 1
                    pos += 1
            seg = source[seg_start:pos]
            all_comments.setdefault(seg_line, []).append(seg)
            if not in_test():
                non_test_comments.setdefault(seg_line, []).append(seg)
            continue

        if kind == "rstr":
            end_marker = '"' + m.group("rhash")
            end_pos = source.find(end_marker, pos)
            end_idx = n if end_pos == -1 else end_pos + len(end_marker)
            line += source.count("\n", pos, end_idx)
            pos = end_idx
            continue

        if kind == "str":
            line += tok.count("\n")
            continue

        if kind == "chr":
            continue

        if kind == "cfgtest":
            cfg_test_pending = True
            continue

        if kind == "attr":
            line += tok.count("\n")
            if not in_test():
                non_test_code.setdefault(line, []).append(tok)
            continue

        if kind == "punct":
            if tok == "{":
                if cfg_test_pending:
                    cfg_test_pending = False
                    test_item_brace_depth = brace_depth
                    test_item_needs_body = False
                elif test_item_needs_body:
                    test_item_brace_depth = brace_depth
                    test_item_needs_body = False
                brace_depth += 1
            elif tok == "}":
                brace_depth = max(0, brace_depth - 1)
                if test_item_brace_depth is not None and brace_depth == test_item_brace_depth:
                    test_item_brace_depth = None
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
                    if cfg_test_pending:
                        cfg_test_pending = False
                    elif test_item_needs_body and test_item_brace_depth is None:
                        test_item_needs_body = False
            continue

    return (
        [(ln, " ".join(parts)) for ln, parts in sorted(non_test_code.items())],
        [(ln, " ".join(parts)) for ln, parts in sorted(non_test_comments.items())],
        [(ln, " ".join(parts)) for ln, parts in sorted(all_comments.items())],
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
        non_test_code, non_test_comments, all_comments = scan_rust_file(source, whole_test)

        # Non-test code checks
        for lineno, code in non_test_code:
            for label, rx in (
                ("non-test-debug-macro", DEBUG_MACRO_RE),
                ("non-test-benchmark-suite", BENCH_SUITE_RE),
                ("non-test-hype", HYPE_RE),
                ("non-test-benchmark-col", BENCH_COL_RE),
                ("non-test-benchmark-qid", BENCH_QUERY_ID_RE),
                ("non-test-audit-tag", AUDIT_TAG_RE),
            ):
                if m := rx.search(code):
                    violations.append(f"{rel}:{lineno}: {label} ({m.group(0)}): {code.strip()[:100]}")

        # Non-test comment checks
        for lineno, cmt in non_test_comments:
            for label, rx in (
                ("non-test-benchmark-suite", BENCH_SUITE_RE),
                ("non-test-hype", HYPE_RE),
                ("non-test-benchmark-col", BENCH_COL_RE),
                ("non-test-benchmark-qid", BENCH_QUERY_ID_RE),
            ):
                if m := rx.search(cmt):
                    violations.append(f"{rel}:{lineno}: {label} ({m.group(0)}): {cmt.strip()[:100]}")

        # All src/ comments checks (production + tests)
        for lineno, cmt in all_comments:
            if m := EMOJI_RE.search(cmt):
                violations.append(f"{rel}:{lineno}: src-comment-emoji ({m.group(0)}): {cmt.strip()[:100]}")
            if m := AUDIT_TAG_RE.search(cmt):
                violations.append(f"{rel}:{lineno}: src-comment-audit-tag ({m.group(0)}): {cmt.strip()[:100]}")
            if m := HYPE_RE.search(cmt):
                violations.append(f"{rel}:{lineno}: src-comment-hype ({m.group(0)}): {cmt.strip()[:100]}")
            if m := ZERO_SHOUT_RE.search(cmt):
                violations.append(f"{rel}:{lineno}: src-comment-zero-shout ({m.group(0)}): {cmt.strip()[:100]}")
            stripped = INLINE_CODE_RE.sub("", cmt)
            if BANG_SHOUT_RE.search(stripped):
                violations.append(f"{rel}:{lineno}: src-comment-shouting (!!): {cmt.strip()[:100]}")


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
