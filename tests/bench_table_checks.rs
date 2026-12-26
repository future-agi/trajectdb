//! Unit tests for the benchmark table checks in `scripts/check_docs_site.py`.
//!
//! The docs workflow runs `check_docs_site.py` on the live pages only. This test runs
//! `scripts/test_check_docs_site.py` under nextest. It feeds the checks tables as published at
//! 4da7aedb6bca and 4be763b166c1 and requires the errors they must raise:
//!
//! - the Multi-Agent artifact records `caches_dropped: []` for both engines. At
//!   4da7aedb6bca its rows carried no label of their own, but the table headers read
//!   `TrajectDB cold / hot`, so the check must also read the header of each table holding such
//!   a row.
//! - same-VM figures must appear exactly as their artifacts record them, so the rounded
//!   and unit-converted figures of the 4be763b166c1 tables must be reported.
//! - A bare `Nx faster than ClickHouse` in documentation or README prose must be reported, while
//!   inline code and tagged examples are left alone.
//! - The README follows the documentation style rules, and a README count of won queries must
//!   link the JSON artifact it comes from. Only the lines named in `README_KEPT_LINES`, kept in
//!   their current wording until their rewrite is reviewed, wait; a phrase in that list that no
//!   longer names a line breaking a rule is reported.
//! - the README slogan check, which once skipped the README, must report the
//!   `Undefeated` and `#1` cells of README.md:68-75 at 8391143878dd, on kept lines as well. The
//!   owner's `Grand Slam` section name is allowed only on the lines named in `README_KEPT_LINES`.
//! - no README or benchmark page may call the soak result bit-exact, bit parity or
//!   verified row visibility; the soak artifact records no code revision, and a line that quotes
//!   its `exact_consistency_verified` flag must say so.
//! - a shard count in a 200x report's TrajectDB labels or its "This Run" scaling-curve
//!   note must equal the coordinator shard count the report records.
//! - a reproduce block on the README or a `docs/benchmarks` page must run every example
//!   it builds, and the 5-benchmark page must link the TPC-H reproduction steps.
//! - documentation prose and the comments of bash, Python and SQL examples must not use
//!   exclamation marks, and every published page under `docs/` must pass that check.
//!
//! The script also requires the current README and results summary to pass both table checks,
//! every page under `docs/` to pass the multiplier check, the current README to pass the slogan
//! check, and the README and `docs/benchmarks` pages to pass the soak and reproduce block
//! checks. No page or tool description may call rollup views O(1). It needs only the
//! standard library.
//!
//! A second test runs `benchmarks/tpch/test_check_tpch_parity.py`, the unit tests of the TPC-H
//! parity checker that writes the win counts the README and documentation cite.
//!
//! A third test runs `deploy/benchmarks/test_real_world_storage.py`, the storage
//! accounting test of the real-world dataset runner. No workflow discovers tests under
//! `deploy/benchmarks/`. It stubs PyArrow, so it needs only the standard library.

use std::path::Path;
use std::process::Command;

const SCRIPT: &str = "scripts/test_check_docs_site.py";
const TPCH_SCRIPT: &str = "benchmarks/tpch/test_check_tpch_parity.py";
const STORAGE_SCRIPT: &str = "deploy/benchmarks/test_real_world_storage.py";

/// Run one standard-library unittest script from the repository root and require a real run.
fn run_python_tests(script: &str) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let output = Command::new("python3")
        .arg(root.join(script))
        .current_dir(root)
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .output()
        .unwrap_or_else(|err| panic!("start python3 {script}: {err}"));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "{script} failed with {}\n--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}",
        output.status
    );
    // unittest exits 0 on some Python versions when it ran no tests; require a real run.
    assert!(
        !stderr.contains("Ran 0 tests") && stderr.lines().any(|line| line.starts_with("OK")),
        "{script} ran no tests\n--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}"
    );
}

#[test]
fn bench_table_checks_report_published_label_and_rounding_errors() {
    run_python_tests(SCRIPT);
}

#[test]
fn tpch_parity_checker_unit_tests_pass() {
    run_python_tests(TPCH_SCRIPT);
}

#[test]
fn real_world_storage_accounting_unit_tests_pass() {
    run_python_tests(STORAGE_SCRIPT);
}
