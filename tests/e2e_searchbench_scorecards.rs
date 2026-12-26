//! CI entry point for the SearchBench 1B scorecard guard.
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

/// `benchmarks/searchbench/test_recompute_searchbench.py` checks that
/// `recompute_searchbench.py` pairs each round's mount with that round's first try, reproduces
/// the committed V3 mount-excluded geomeans and published-reference win counts from the JSON,
/// and refuses any figure that includes the mount when the JSON has no per-round mount values.
/// It also reads `SCORECARD_1B_GCP_V3_FINAL.md`: the headline figures it cites must still be
/// printed there, and the withdrawn mount-inclusive geomeans (472.24 and 603.09 ms) may appear
/// only struck through or in the withdrawal notice, never as a time that beats another engine.
#[test]
fn searchbench_1b_recompute_script_runs_in_ci() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let script = "benchmarks/searchbench/test_recompute_searchbench.py";
    // `-I` ignores PYTHONDONTWRITEBYTECODE, so `-B` keeps bytecode out of the tree.
    let output = Command::new("python3")
        .arg("-I")
        .arg("-B")
        .arg(root.join(script))
        .arg("-v")
        .current_dir(root)
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .output()
        .unwrap_or_else(|err| panic!("start python3 {script}: {err}"));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "{script} failed with {}\n--- stdout ---\n{}\n--- stderr ---\n{stderr}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
    );
    // `unittest -v` names every test it ran on stderr; require the pairing, V3 and scorecard
    // cases.
    for name in [
        "test_each_mount_pairs_with_its_own_first_try",
        "test_median_plus_median_is_reported_as_drift",
        "test_mount_excluded_figures_match_the_json",
        "test_published_reference_win_counts",
        "test_no_figure_including_the_mount_can_be_recomputed",
        "test_scorecard_prints_the_cited_figures",
        "test_mount_inclusive_claim_stays_withdrawn",
        "test_withdrawal_check_catches_a_restored_claim",
    ] {
        assert!(stderr.contains(name), "{script} did not run {name}:\n{stderr}");
    }
    assert!(!stderr.contains("skipped="), "{script} skipped tests:\n{stderr}");
}
