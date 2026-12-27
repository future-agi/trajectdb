//! CI entry point for the archived ClickBench scorecard checks.
//!
//! `benchmarks/clickbench/generate_scorecard.py --check` requires `SCORECARD_100M_GCP.md` to hold
//! the whole table rendered from `gcp_100m_c4a_standard_16.json`, and the parity summary to agree
//! with the per-query verdicts. The `ArchivedScorecard` tests in
//! `benchmarks/clickbench/test_parity.py` show that the check rejects a changed timing, a
//! contradicting summary and a repeated query identifier, that a subset report stays
//! unverified, and that the scorecard notes the literal-keyed build behind its Q28 row.
//! Both need only `python3`, and CI runs `cargo nextest run --all-targets`, so no
//! workflow change is needed. The DuckDB-backed `ClickBenchParity` tests in the same file need
//! Python DuckDB and a built example; run them as that file describes.

use std::path::Path;
use std::process::{Command, Output};

fn run_python(root: &Path, args: &[&str]) -> Output {
    let output = Command::new("python3")
        .args(args)
        .current_dir(root)
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .output()
        .unwrap_or_else(|err| panic!("start python3 {args:?}: {err}"));
    assert!(
        output.status.success(),
        "python3 {args:?} failed with {}\n--- stdout ---\n{}\n--- stderr ---\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

#[test]
fn clickbench_scorecard_matches_artifact_and_rejects_drift() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    run_python(root, &["benchmarks/clickbench/generate_scorecard.py", "--check"]);
    let archive_tests = ["benchmarks/clickbench/test_parity.py", "-v", "ArchivedScorecard"];
    let output = run_python(root, &archive_tests);
    // unittest prints its summary on stderr; check that all three archive tests ran and passed.
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Ran 3 tests") && stderr.contains("\nOK"),
        "test_parity.py did not run all three archive tests:\n{stderr}"
    );
}
