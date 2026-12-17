//! TRA-143: `scripts/check_docs_site.py` requires `docs/assets/metrics/tests.svg` to equal
//! `render_test_badge()` from `scripts/metric_badges.py`. The offline brand generator
//! (`scripts/generate_brand_assets.py`) also writes `tests.svg` by default, so it must produce
//! that same render. `scripts/test_metric_badges.py` checks this, and CI runs `cargo nextest run
//! --all-targets`, so this test is its CI entry point. The Python test stubs Pillow when it is
//! missing, so it needs only a stock `python3`.

use std::path::Path;
use std::process::Command;

const SCRIPT: &str = "scripts/test_metric_badges.py";

#[test]
fn tra143_brand_generator_tests_badge_equals_render_test_badge() {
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
    // unittest prints its summary on stderr; check that both tests ran and passed.
    assert!(
        stderr.contains("Ran 2 tests") && stderr.contains("\nOK"),
        "{SCRIPT} did not run both tests:\n--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}"
    );
}
