//! Runs `benchmarks/ann/test_cohere_scorecard.py` from the Rust suite that CI already
//! executes (`cargo nextest run --all-targets`), so no workflow change is needed.
//!
//! The script fails when README.md, a docs page or a `benchmarks/ann/*.md` page publishes the
//! Qdrant or LanceDB comparison (their harnesses are not in this repository), or when a figure on a
//! README or docs line that cites the Cohere scorecard or artifact is not a TrajectDB value in
//! `benchmarks/ann/gcp_cohere_1m_c4a_standard_16.json`. It also fails when a README or docs line
//! pairs the embedded 9,738 QPS figure with a SQL-Native, RLS, LWW, GDPR or Sub-ms claim.

use std::path::Path;
use std::process::Command;

#[test]
fn cohere_scorecard_and_cited_figures_match_the_artifact() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let script = root.join("benchmarks/ann/test_cohere_scorecard.py");
    let output = Command::new("python3")
        .arg(&script)
        .current_dir(root)
        .output()
        .unwrap_or_else(|err| panic!("start python3 {}: {err}", script.display()));
    assert!(
        output.status.success(),
        "{} failed with {}\n--- stdout ---\n{}\n--- stderr ---\n{}",
        script.display(),
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
