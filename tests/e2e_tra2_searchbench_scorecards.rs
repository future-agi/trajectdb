//! CI entry point for the SearchBench 1B scorecard guard (TRA-2).
//!
//! `benchmarks/searchbench/test_scorecard_parity_cells.py` checks that every per-query Parity
//! cell in the three 1B scorecards equals the status in the committed JSON, that no scorecard
//! claims 1B oracle or DuckDB verification the JSON does not back (the external oracle exists at
//! 1M only), and that no scorecard calls the published AWS reference numbers head-to-head. It
//! also checks that the 1M record `verification_1m_2026-12-12.json` names the committed
//! `oracle_1m.json` by hash and that its counts and timing means match its per-query rows. No
//! workflow ran it on its own, so this test runs it under `cargo nextest run --all-targets`.

use std::path::Path;
use std::process::Command;

#[test]
fn searchbench_1b_scorecard_guard_runs_in_ci() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let script = "benchmarks/searchbench/test_scorecard_parity_cells.py";
    let output = Command::new("python3")
        .arg(root.join(script))
        .arg("-v")
        .current_dir(root)
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .output()
        .unwrap_or_else(|err| panic!("start python3 {script}: {err}"));
    assert!(
        output.status.success(),
        "{script} failed with {}\n--- stdout ---\n{}\n--- stderr ---\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
