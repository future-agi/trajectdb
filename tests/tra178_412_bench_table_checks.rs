//! Unit tests for the benchmark table checks in `scripts/check_docs_site.py` (TRA-178, TRA-412).
//!
//! The docs workflow runs `check_docs_site.py` on the live pages only. This test runs
//! `scripts/test_check_docs_site.py` under nextest. It feeds the checks tables as published at
//! 4da7aedb6bca and 4be763b166c1 and requires the errors they must raise:
//!
//! - TRA-412: the Multi-Agent artifact records `caches_dropped: []` for both engines. At
//!   4da7aedb6bca its rows carried no label of their own, but the table headers read
//!   `TrajectDB cold / hot`, so the check must also read the header of each table holding such
//!   a row.
//! - TRA-178: same-VM figures must appear exactly as their artifacts record them, so the rounded
//!   and unit-converted figures of the 4be763b166c1 tables must be reported.
//! - A bare `Nx faster than ClickHouse` in documentation prose must be reported, while inline
//!   code, tagged examples and the README are left alone.
//!
//! The script also requires the current README and results summary to pass both table checks,
//! and every page under `docs/` to pass the multiplier check. It needs only the standard library.

use std::path::Path;
use std::process::Command;

const SCRIPT: &str = "scripts/test_check_docs_site.py";

#[test]
fn bench_table_checks_report_published_label_and_rounding_errors() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let output = Command::new("python3")
        .arg(root.join(SCRIPT))
        .current_dir(root)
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
    // unittest exits 0 on some Python versions when it ran no tests; require a real run.
    assert!(
        !stderr.contains("Ran 0 tests") && stderr.lines().any(|line| line.starts_with("OK")),
        "{SCRIPT} ran no tests\n--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}"
    );
}
