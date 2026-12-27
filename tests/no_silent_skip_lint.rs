//! No test may pass after skipping its subject without a trace, in any workflow.
//!
//! Rust's test harness has no runtime "skipped" result, so a test that returns early because a
//! tool is missing reports `ok`. Three pieces keep that visible:
//! - `tests/support/require.rs`: `require_or_skip` panics when `TDB_STRICT_SKIPS=1` (set by the
//!   Rust gate workflow) or the capability's older variable is set, and otherwise prints a
//!   `[SKIP] ` line.
//! - This lint: every skip-marker line in `tests/` and `examples/` must be gated (a strict
//!   variable and a `panic!` just above it, or a call of `require_or_skip`), an early
//!   `return` right after a tool probe must go through `require_or_skip`, a `panic!` or an
//!   `assert!`, and an `if <tool probe> {` block must have an `else`. Live-PostgreSQL `SKIPPING`
//!   lines are checked per site by `live_pg_ci_gate.rs`.
//! - `scripts/ci/check_no_silent_skips.py`: after the run, fails when a passing test in the
//!   nextest JUnit report printed a skip marker. Its unit tests run here.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::require::{Capability, SKIP_PREFIX, STRICT_VAR, skip_line, strict_var_with};

// Built with `concat!` so this file never matches its own scan.
const SKIP_MARKERS: [&str; 4] = [
    concat!("[SK", "IP]"),
    concat!("SKIP", "PING"),
    concat!("Skip", "ping"),
    concat!("SKIP", "PED"),
];
const LIVE_PG_SKIP_MARKER: &str = concat!("SKIP", "PING");
const LIVE_PG_MARKER: &str = concat!("(\"init", "db\")");
const GATE_VARS: [&str; 5] = [
    concat!("TDB_STRICT_", "SKIPS"),
    concat!("TDB_REQUIRE_", "LIVE_PG"),
    concat!("TDB_REQUIRE_", "DUCKDB"),
    concat!("TRA23_REQUIRE_", "PYARROW"),
    concat!("TRAJECTDB_REQUIRE_", "NATIVE_DRIVERS"),
];
const HELPER_CALL: &str = concat!("require_or_", "skip(");
const PANIC_CALL: &str = concat!("pan", "ic!(");
const ASSERT_CALL: &str = concat!("asse", "rt!(");
const PROBE_MARKERS: [&str; 5] = [
    concat!("\"--", "version\""),
    concat!("\"import ", "duckdb"),
    concat!("\"import ", "pyarrow"),
    concat!("\"import ", "clickhouse_driver"),
    // A `version` subcommand probe, such as `helm version`.
    concat!("arg(\"", "version\")"),
];
const EARLY_RETURNS: [&str; 4] = [
    concat!("ret", "urn;"),
    concat!("ret", "urn false;"),
    concat!("ret", "urn None;"),
    concat!("ret", "urn Ok(());"),
];
/// How far above a skip line its gate may sit.
const GATE_LOOKBACK_LINES: usize = 8;
/// How far below a tool probe an ungated early return is reported.
const PROBE_LOOKAHEAD_LINES: usize = 10;
const SKIPPED_FILES: [&str; 2] = ["tests/no_silent_skip_lint.rs", "tests/support/require.rs"];

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn collect_rs(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_rs(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

/// Every `.rs` file under `tests/` and `examples/` except this lint and the helper, as
/// `(repo-relative path, text)`.
fn scanned_files() -> Vec<(String, String)> {
    let root = repo_root();
    let mut paths = Vec::new();
    collect_rs(&root.join("tests"), &mut paths);
    collect_rs(&root.join("examples"), &mut paths);
    paths.sort();
    paths
        .into_iter()
        .filter_map(|path| {
            let rel = path
                .strip_prefix(&root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            if SKIPPED_FILES.contains(&rel.as_str()) {
                return None;
            }
            let text = fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
            Some((rel, text))
        })
        .collect()
}

fn is_comment(line: &str) -> bool {
    line.trim_start().starts_with("//")
}

fn has_skip_marker(line: &str) -> bool {
    !is_comment(line) && SKIP_MARKERS.iter().any(|m| line.contains(m))
}

/// A strict variable and a `panic!` in the lines just above `idx`, or a call of the helper.
fn gated_above(lines: &[&str], idx: usize) -> bool {
    let window = &lines[idx.saturating_sub(GATE_LOOKBACK_LINES)..idx];
    window.iter().any(|l| l.contains(HELPER_CALL))
        || (window.iter().any(|l| GATE_VARS.iter().any(|v| l.contains(v)))
            && window.iter().any(|l| l.contains(PANIC_CALL)))
}

/// Index of the line declaring the function that contains `idx`, if any.
fn enclosing_fn(lines: &[&str], idx: usize) -> Option<usize> {
    lines[..=idx].iter().rposition(|l| {
        let t = l.trim_start();
        t.starts_with("fn ") || t.starts_with("pub fn ") || t.starts_with("pub(crate) fn ")
    })
}

/// The function at `fn_idx` is marked `#[ignore = "..."]`, so it is reported as ignored.
fn is_ignored_test(lines: &[&str], fn_idx: usize) -> bool {
    lines[fn_idx.saturating_sub(4)..fn_idx]
        .iter()
        .any(|l| l.trim_start().starts_with("#[ignore"))
}

/// The name of a free function declared at column 0 on `line`.
fn top_level_fn_name(line: &str) -> Option<&str> {
    let rest = line.strip_prefix("fn ")?;
    let end = rest.find(['(', '<'])?;
    Some(&rest[..end])
}

/// 1-based lines of skip markers in `text` that are not gated.
///
/// A marker inside a free function (a reporting helper) is gated when the helper has at least
/// one call and every call is gated or sits in an ignored test.
fn ungated_skip_markers(text: &str) -> Vec<usize> {
    let lines: Vec<&str> = text.lines().collect();
    let live_pg_file = text.contains(LIVE_PG_MARKER);
    let mut out = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        if !has_skip_marker(line) {
            continue;
        }
        let only_live_pg_marker = SKIP_MARKERS
            .iter()
            .filter(|m| line.contains(*m))
            .all(|m| *m == LIVE_PG_SKIP_MARKER);
        if live_pg_file && only_live_pg_marker {
            continue; // checked per site by live_pg_ci_gate.rs
        }
        if gated_above(&lines, idx) {
            continue;
        }
        let fn_idx = enclosing_fn(&lines, idx);
        if fn_idx.is_some_and(|f| is_ignored_test(&lines, f)) {
            continue;
        }
        let helper = fn_idx.and_then(|f| top_level_fn_name(lines[f]).map(|name| (f, name)));
        if let Some((def_idx, name)) = helper {
            let call = format!("{name}(");
            let calls: Vec<usize> = lines
                .iter()
                .enumerate()
                .filter(|(i, l)| *i != def_idx && !is_comment(l) && l.contains(&call))
                .map(|(i, _)| i)
                .collect();
            let all_gated = !calls.is_empty()
                && calls.iter().all(|&c| {
                    gated_above(&lines, c)
                        || enclosing_fn(&lines, c).is_some_and(|f| is_ignored_test(&lines, f))
                });
            if all_gated {
                continue;
            }
        }
        out.push(idx + 1);
    }
    out
}

/// 1-based lines of early returns that follow a tool probe with no helper, `panic!` or `assert!`
/// between them.
fn ungated_probe_returns(text: &str) -> Vec<usize> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        if is_comment(line) || !PROBE_MARKERS.iter().any(|m| line.contains(m)) {
            continue;
        }
        let end = (idx + 1 + PROBE_LOOKAHEAD_LINES).min(lines.len());
        for (offset, next) in lines[idx + 1..end].iter().enumerate() {
            let t = next.trim();
            if next.starts_with("fn ") || t.starts_with("#[test]") {
                break;
            }
            if next.contains(HELPER_CALL) || next.contains(PANIC_CALL) || next.contains(ASSERT_CALL)
            {
                break;
            }
            if EARLY_RETURNS.contains(&t) {
                out.push(idx + 1 + offset + 1);
                break;
            }
        }
    }
    out
}

/// A one-line `if <tool probe> {` that runs its block only when the tool is present. A negated
/// probe (`if !...`) is the skip branch itself and is left to the checks above.
fn is_probe_if(line: &str) -> bool {
    let body = line.trim_start();
    !is_comment(line)
        && body.starts_with("if ")
        && !body.starts_with("if !")
        && line.trim_end().ends_with('{')
        && PROBE_MARKERS.iter().any(|m| line.contains(m))
}

/// 1-based lines of `if <tool probe> {` blocks that close without an `else`: when the tool is
/// missing the block is skipped and the test passes without a trace. The block's end is the
/// first later line that starts with `}` at the `if` line's indentation (rustfmt layout).
fn probe_ifs_without_else(text: &str) -> Vec<usize> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        if !is_probe_if(line) {
            continue;
        }
        let indent = &line[..line.len() - line.trim_start().len()];
        let close = lines[idx + 1..]
            .iter()
            .find(|l| l.strip_prefix(indent).is_some_and(|rest| rest.starts_with('}')));
        if close.is_some_and(|l| l.trim_end().strip_prefix(indent) == Some("}")) {
            out.push(idx + 1);
        }
    }
    out
}

#[test]
fn every_skip_marker_in_tests_and_examples_is_gated() {
    let files = scanned_files();
    assert!(
        files.len() >= 400,
        "expected at least 400 .rs files under tests/ and examples/, found {}; the scan may be broken",
        files.len()
    );
    let markers: usize = files
        .iter()
        .map(|(_, text)| text.lines().filter(|l| has_skip_marker(l)).count())
        .sum();
    assert!(
        markers >= 15,
        "expected at least 15 skip-marker lines, found {markers}; the scan may be broken"
    );
    let ungated: Vec<String> = files
        .iter()
        .flat_map(|(name, text)| {
            ungated_skip_markers(text)
                .into_iter()
                .map(move |line| format!("{name}:{line}"))
        })
        .collect();
    assert!(
        ungated.is_empty(),
        "skip lines that still let the test pass when {STRICT_VAR}=1 is set; call \
         require_or_skip from tests/support/require.rs instead: {ungated:?}"
    );
}

#[test]
fn every_early_return_after_a_tool_probe_goes_through_the_helper() {
    let files = scanned_files();
    let probes: usize = files
        .iter()
        .map(|(_, text)| {
            text.lines()
                .filter(|l| !is_comment(l) && PROBE_MARKERS.iter().any(|m| l.contains(m)))
                .count()
        })
        .sum();
    assert!(
        probes >= 20,
        "expected at least 20 tool probes under tests/ and examples/, found {probes}; the scan \
         may be broken"
    );
    let silent: Vec<String> = files
        .iter()
        .flat_map(|(name, text)| {
            ungated_probe_returns(text)
                .into_iter()
                .map(move |line| format!("{name}:{line}"))
        })
        .collect();
    assert!(
        silent.is_empty(),
        "early returns after a tool probe that pass silently; call require_or_skip from \
         tests/support/require.rs before returning: {silent:?}"
    );
}

#[test]
fn every_if_on_a_tool_probe_has_an_else() {
    let files = scanned_files();
    let probe_ifs: usize = files
        .iter()
        .map(|(_, text)| text.lines().filter(|l| is_probe_if(l)).count())
        .sum();
    assert!(
        probe_ifs >= 1,
        "expected at least one `if <tool probe> {{` line under tests/ and examples/, found \
         {probe_ifs}; the scan may be broken"
    );
    let silent: Vec<String> = files
        .iter()
        .flat_map(|(name, text)| {
            probe_ifs_without_else(text)
                .into_iter()
                .map(move |line| format!("{name}:{line}"))
        })
        .collect();
    assert!(
        silent.is_empty(),
        "`if <tool probe> {{` blocks with no else let the test pass when the tool is missing; add \
         an else that calls require_or_skip from tests/support/require.rs: {silent:?}"
    );
}

#[test]
fn lint_reports_a_planted_probe_if_without_else() {
    let probe_if = |negation: &str, close: &str| {
        format!(
            "#[test]\nfn t() {{\n    if {negation}Command::new(\"node\").arg({}).output().is_ok() {{\n        \
             let js = \"\n    console.log(1)\n\";\n        run(js);\n{close}\n}}\n",
            PROBE_MARKERS[0]
        )
    };
    let skip_else =
        format!("    }} else {{\n        crate::require::{HELPER_CALL}cap, \"missing\");\n    }}");
    // No else: when node is missing the block is skipped and the test passes.
    assert_eq!(probe_ifs_without_else(&probe_if("", "    }")), vec![3]);
    // With an else; the same-indent line inside the string literal is not the block's end.
    assert!(probe_ifs_without_else(&probe_if("", &skip_else)).is_empty());
    // A negated probe is the skip branch itself.
    assert!(probe_ifs_without_else(&probe_if("!", "    }")).is_empty());
    // A `version` subcommand probe counts too.
    let helm_if = format!(
        "#[test]\nfn t() {{\n    if Command::new(\"helm\").{}.output().is_ok_and(|o| o.status.success()) \
         {{\n        run();\n    }}\n}}\n",
        PROBE_MARKERS[4]
    );
    assert_eq!(probe_ifs_without_else(&helm_if), vec![3]);
}

/// The live-PostgreSQL and native-driver switches go through `strict_var`, so `TDB_STRICT_SKIPS=1`
/// makes those sites fail as well as their older variables do. A site that reads only the older
/// variable would still pass silently under the single strict switch.
#[test]
fn live_pg_and_native_driver_switches_honour_the_strict_variable() {
    const DIRECT_READS: [&str; 2] = [
        concat!("env::var(\"TDB_REQUIRE_", "LIVE_PG\")"),
        concat!("env::var(\"TRAJECTDB_REQUIRE_", "NATIVE_DRIVERS\")"),
    ];
    const LIVE_PG_CAP: &str = concat!("Capability::", "LivePg");
    const NATIVE_CAP: &str = concat!("Capability::", "NativeDrivers");
    let files = scanned_files();
    let count = |needle: &str| -> usize {
        files
            .iter()
            .map(|(_, text)| {
                text.lines()
                    .filter(|l| !is_comment(l) && l.contains(needle))
                    .count()
            })
            .sum()
    };
    assert!(
        count(LIVE_PG_CAP) >= 15,
        "expected at least 15 live-PG switches through {LIVE_PG_CAP}, found {}; the scan may be \
         broken",
        count(LIVE_PG_CAP)
    );
    assert!(
        count(NATIVE_CAP) >= 1,
        "expected the native-driver switch to go through {NATIVE_CAP}"
    );
    let direct: Vec<String> = files
        .iter()
        .flat_map(|(name, text)| {
            text.lines()
                .enumerate()
                .filter(|(_, l)| !is_comment(l) && DIRECT_READS.iter().any(|r| l.contains(r)))
                .map(move |(i, _)| format!("{name}:{}", i + 1))
        })
        .collect();
    assert!(
        direct.is_empty(),
        "these lines read the older variable only, so {STRICT_VAR}=1 does not make them fail; \
         use crate::require::strict_var({LIVE_PG_CAP}) or strict_var({NATIVE_CAP}): {direct:?}"
    );
}

#[test]
fn lint_reports_planted_ungated_skips_and_accepts_gated_ones() {
    let ungated = format!(
        "#[test]\nfn t() {{\n    if !found {{\n        eprintln!(\"{} tool: missing\");\n        \
         return;\n    }}\n}}\n",
        SKIP_MARKERS[0]
    );
    assert_eq!(ungated_skip_markers(&ungated), vec![4]);

    // The past-tense marker counts too, including in a multi-line message.
    let skipped = format!(
        "#[test]\nfn t() {{\n    if is_root {{\n        eprintln!(\n            \"{} t: root\"\n        \
         );\n        return;\n    }}\n}}\n",
        SKIP_MARKERS[3]
    );
    assert_eq!(ungated_skip_markers(&skipped), vec![5]);
    let skipped_gated = format!(
        "#[test]\nfn t() {{\n    if is_root {{\n        if std::env::var(\"{}\").is_ok() {{\n            \
         {PANIC_CALL}\"root\");\n        }}\n        eprintln!(\"{} t: root\");\n        return;\n    \
         }}\n}}\n",
        GATE_VARS[0], SKIP_MARKERS[3]
    );
    assert!(ungated_skip_markers(&skipped_gated).is_empty(), "{skipped_gated}");

    let gated = format!(
        "#[test]\nfn t() {{\n    if !found {{\n        if std::env::var(\"{}\").is_ok() {{\n            \
         {PANIC_CALL}\"missing\");\n        }}\n        eprintln!(\"{} tool: missing\");\n        \
         return;\n    }}\n}}\n",
        GATE_VARS[0], SKIP_MARKERS[1]
    );
    assert!(ungated_skip_markers(&gated).is_empty(), "{gated}");

    // A reporting helper is gated only when every call of it is. The filler steps keep the
    // second call more than GATE_LOOKBACK_LINES below the first call's gate.
    let helper = |second_call_gated: bool| {
        let gate = if second_call_gated {
            format!("    }} else if strict {{\n        {PANIC_CALL}\"{} set\");\n", GATE_VARS[4])
        } else {
            String::new()
        };
        format!(
            "fn report_skip(m: &str) {{\n    eprintln!(\"{} {{m}}\");\n}}\n\n#[test]\nfn t() {{\n    \
             if a {{\n        run();\n    }} else if strict {{\n        {PANIC_CALL}\"{} set\");\n    \
             }} else {{\n        report_skip(\"a\");\n    }}\n    if b {{\n        run();\n        \
             step(1);\n        step(2);\n        step(3);\n        step(4);\n{gate}    \
             }} else {{\n        report_skip(\"b\");\n    }}\n}}\n",
            SKIP_MARKERS[0], GATE_VARS[4]
        )
    };
    assert_eq!(ungated_skip_markers(&helper(false)), vec![2]);
    assert!(ungated_skip_markers(&helper(true)).is_empty());

    // An ignored test may print a marker: it is reported as ignored, not passed.
    let ignored = format!(
        "#[test]\n#[ignore = \"needs swiftc\"]\nfn t() {{\n    eprintln!(\"{} swift\");\n}}\n",
        SKIP_MARKERS[0]
    );
    assert!(ungated_skip_markers(&ignored).is_empty());

    // A live-PG skip line is left to live_pg_ci_gate.rs; other markers in that file are not.
    let live_pg = format!(
        "let initdb = find_pg_binary{LIVE_PG_MARKER};\nfn t() {{\n    eprintln!(\"{} pg\");\n    \
         eprintln!(\"{} other\");\n}}\n",
        SKIP_MARKERS[1], SKIP_MARKERS[0]
    );
    assert_eq!(ungated_skip_markers(&live_pg), vec![4]);

    // Comments never count.
    assert!(ungated_skip_markers(&format!("// {} in prose\n", SKIP_MARKERS[2])).is_empty());
}

#[test]
fn lint_reports_a_planted_silent_return_after_a_probe() {
    let silent = format!(
        "#[test]\nfn t() {{\n    let ok = Command::new(\"node\")\n        .arg({})\n        \
         .output()\n        .is_ok();\n    if !ok {{\n        {}\n    }}\n}}\n",
        PROBE_MARKERS[0], EARLY_RETURNS[0]
    );
    assert_eq!(ungated_probe_returns(&silent), vec![8]);

    let helper = format!(
        "#[test]\nfn t() {{\n    let ok = Command::new(\"python3\")\n        .args([\"-c\", {}\"])\n        \
         .status()\n        .is_ok();\n    if !ok {{\n        crate::require::{HELPER_CALL}cap, \
         \"missing\");\n        {}\n    }}\n}}\n",
        PROBE_MARKERS[1], EARLY_RETURNS[0]
    );
    assert!(ungated_probe_returns(&helper).is_empty(), "{helper}");

    let found_tool = format!(
        "fn find() -> Option<String> {{\n    if Command::new(\"cc\").arg({}).output().is_ok() {{\n        \
         return Some(\"cc\".into());\n    }}\n    None\n}}\n",
        PROBE_MARKERS[0]
    );
    assert!(ungated_probe_returns(&found_tool).is_empty());
}

#[test]
fn strict_skip_variables_and_skip_line_format() {
    let env = |pairs: &'static [(&'static str, &'static str)]| {
        move |key: &str| {
            pairs
                .iter()
                .find(|(k, _)| *k == key)
                .map(|(_, v)| (*v).to_owned())
        }
    };
    assert_eq!(strict_var_with(Capability::DuckDb, env(&[])), None);
    assert_eq!(
        strict_var_with(Capability::Uv, env(&[("TDB_STRICT_SKIPS", "1")])),
        Some(STRICT_VAR)
    );
    assert_eq!(
        strict_var_with(Capability::DuckDb, env(&[("TDB_REQUIRE_DUCKDB", "1")])),
        Some("TDB_REQUIRE_DUCKDB")
    );
    assert_eq!(
        strict_var_with(
            Capability::PyArrowFlight,
            env(&[("TRA23_REQUIRE_PYARROW", "true")])
        ),
        Some("TRA23_REQUIRE_PYARROW")
    );
    for (capability, alias) in [
        (Capability::LivePg, "TDB_REQUIRE_LIVE_PG"),
        (Capability::NativeDrivers, "TRAJECTDB_REQUIRE_NATIVE_DRIVERS"),
        (Capability::DocToolchain, "TRAJECTDB_REQUIRE_DOC_TOOLCHAIN"),
        (Capability::MixedVersionPreviousBin, "TDB_REQUIRE_MIXED_VERSION"),
    ] {
        assert_eq!(capability.alias_var(), Some(alias));
        let lookup = move |key: &str| {
            if key == alias {
                Some("1".to_owned())
            } else {
                None
            }
        };
        assert_eq!(strict_var_with(capability, lookup), Some(alias));
        assert_eq!(
            strict_var_with(capability, env(&[("TDB_STRICT_SKIPS", "1")])),
            Some(STRICT_VAR)
        );
    }
    assert_eq!(Capability::NonRoot.alias_var(), None);
    assert_eq!(
        strict_var_with(Capability::NonRoot, env(&[("TDB_STRICT_SKIPS", "1")])),
        Some(STRICT_VAR)
    );
    assert_eq!(Capability::Python3.alias_var(), None);
    assert_eq!(
        strict_var_with(Capability::Python3, env(&[("TDB_STRICT_SKIPS", "1")])),
        Some(STRICT_VAR)
    );
    assert_eq!(
        skip_line(Capability::Python3, "python3 is not on PATH"),
        "[SKIP] python3: python3 is not on PATH"
    );
    // An alias is per capability, and "0" is not set.
    assert_eq!(
        strict_var_with(Capability::Uv, env(&[("TDB_REQUIRE_DUCKDB", "1")])),
        None
    );
    assert_eq!(
        strict_var_with(Capability::Node, env(&[("TDB_STRICT_SKIPS", "0")])),
        None
    );

    let line = skip_line(Capability::DuckDb, "python3 duckdb module is missing");
    assert_eq!(line, "[SKIP] duckdb: python3 duckdb module is missing");
    assert!(line.starts_with(SKIP_PREFIX));
    // The JUnit scan matches the same prefix.
    let scan = fs::read_to_string(repo_root().join("scripts/ci/check_no_silent_skips.py")).unwrap();
    assert!(
        scan.contains(r"\[SKIP\] "),
        "check_no_silent_skips.py must match the {SKIP_PREFIX:?} prefix"
    );
    // ... and every other marker this lint knows, so a test that prints one fails both checks.
    for pattern in [r"SKIPP(ING|ED)\b", "Skipping "] {
        assert!(
            scan.contains(pattern),
            "check_no_silent_skips.py must match {pattern:?} at the start of a line"
        );
    }
}

#[test]
fn junit_skip_scan_unit_tests_pass() {
    const SCRIPT: &str = "scripts/ci/test_check_no_silent_skips.py";
    let root = repo_root();
    let output = Command::new("python3")
        .arg(root.join(SCRIPT))
        .current_dir(&root)
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .output()
        .unwrap_or_else(|err| panic!("start python3 {SCRIPT}: {err}"));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "{SCRIPT} failed with {}\n--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}",
        output.status
    );
    assert!(
        !stderr.contains("Ran 0 tests") && stderr.lines().any(|line| line.starts_with("OK")),
        "{SCRIPT} ran no tests\n--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}"
    );
}
