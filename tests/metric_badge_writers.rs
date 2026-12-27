//! `scripts/check_docs_site.py` requires `docs/assets/metrics/tests.svg` to equal
//! `render_test_badge()` from `scripts/metric_badges.py`. The offline brand generator
//! (`scripts/generate_brand_assets.py`) also writes `tests.svg` by default, so it must produce
//! that same render. `scripts/test_metric_badges.py` checks this, and CI runs `cargo nextest run
//! --all-targets`, so this test is its CI entry point. The Python test stubs Pillow when it is
//! missing, so it needs only a stock `python3`.

use std::path::Path;
use std::process::Command;

const SCRIPT: &str = "scripts/test_metric_badges.py";

#[test]
fn brand_generator_tests_badge_equals_render_test_badge() {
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

/// The scheduled metrics workflow either does not write `tests.svg` at all, or writes it only
/// through `scripts/metric_badges.py`. A second writer with its own counting rule produces a badge
/// that `check_docs_site.py` rejects.
#[test]
fn metrics_workflow_writes_tests_badge_only_through_the_shared_writer() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let path = root.join(".github/workflows/metrics-badges.yml");
    let workflow = std::fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("read {}: {err}", path.display()));
    let lines: Vec<&str> = workflow.lines().collect();

    let commit = lines
        .iter()
        .position(|l| l.contains("git add docs/assets/metrics/"))
        .expect("metrics-badges.yml must commit docs/assets/metrics/");
    // Refreshing tests.svg from this workflow is optional. Any call to the shared writer must be
    // its own `run:` line and must come before the commit of the badges.
    for (idx, line) in lines.iter().enumerate() {
        let t = line.trim();
        if t.contains("metric_badges.py") && !t.starts_with('#') && !t.starts_with("- name:") {
            assert_eq!(
                t, "run: python3 scripts/metric_badges.py",
                "metrics-badges.yml must call the shared writer as `run: python3 \
                 scripts/metric_badges.py`"
            );
            assert!(
                idx < commit,
                "metrics-badges.yml must run scripts/metric_badges.py before it commits the badges"
            );
        }
    }

    for literal in ["\"tests.svg\"", "'tests.svg'", "tokio::)?test"] {
        assert!(
            !workflow.contains(literal),
            "metrics-badges.yml contains {literal}, a tests.svg writer or test counter of its own; \
             render tests.svg only with scripts/metric_badges.py"
        );
    }
}

/// The lines of the workflow step that contains line `idx` (0-based).
fn step_of<'a>(lines: &[&'a str], idx: usize) -> Vec<&'a str> {
    let start = lines[..=idx]
        .iter()
        .rposition(|l| l.trim_start().starts_with("- "))
        .unwrap_or_else(|| panic!("line {} is not inside a workflow step", idx + 1));
    let end = lines[idx + 1..]
        .iter()
        .position(|l| l.trim_start().starts_with("- "))
        .map_or(lines.len(), |off| idx + 1 + off);
    lines[start..end].to_vec()
}

/// Pushes and pull requests made with GITHUB_TOKEN start no workflows, so a badge pull request
/// made that way never gets the CI checks main requires. The workflow must mint a GitHub App token
/// before checkout, push and open the pull request with it, refuse to publish without it, and
/// never skip CI in the commit message.
#[test]
fn metrics_workflow_publishes_with_an_app_token_and_never_skips_ci() {
    const APP_TOKEN: &str = "${{ steps.app-token.outputs.token }}";
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let path = root.join(".github/workflows/metrics-badges.yml");
    let workflow = std::fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("read {}: {err}", path.display()));
    let lines: Vec<&str> = workflow.lines().collect();

    for literal in [
        "[skip ci]",
        "[ci skip]",
        "[no ci]",
        "[skip actions]",
        "[actions skip]",
        "skip-checks",
    ] {
        assert!(
            !workflow.contains(literal),
            "metrics-badges.yml contains `{literal}`; the badge pull request must run CI"
        );
    }
    for grant in ["contents: write", "pull-requests: write"] {
        assert!(
            !workflow.contains(grant),
            "metrics-badges.yml grants GITHUB_TOKEN `{grant}`; publish only with the App token"
        );
    }

    let find = |needle: &str| -> usize {
        lines
            .iter()
            .position(|l| l.contains(needle))
            .unwrap_or_else(|| panic!("metrics-badges.yml must contain `{needle}`"))
    };

    let mint = find("uses: actions/create-github-app-token@");
    assert!(
        step_of(&lines, mint).iter().any(|l| l.trim() == "id: app-token"),
        "the create-github-app-token step must have `id: app-token`"
    );

    let checkout = find("uses: actions/checkout@");
    assert_eq!(
        workflow.matches("uses: actions/checkout@").count(),
        1,
        "metrics-badges.yml must check out the repository exactly once, with the App token"
    );
    assert!(
        mint < checkout,
        "mint the App token before actions/checkout, whose persisted credential `git push` uses"
    );
    let checkout_step = step_of(&lines, checkout);
    let checkout_token = format!("token: {APP_TOKEN}");
    assert!(
        checkout_step.iter().any(|l| l.trim() == checkout_token),
        "actions/checkout must use `{checkout_token}`: {checkout_step:?}"
    );

    let publish_step = step_of(&lines, find("gh pr create"));
    let gh_token = format!("GH_TOKEN: {APP_TOKEN}");
    assert!(
        publish_step.iter().any(|l| l.trim() == gh_token),
        "the step that opens the badge pull request must set `{gh_token}`"
    );
    for step in [&checkout_step, &publish_step] {
        assert!(
            !step
                .iter()
                .any(|l| l.contains("secrets.GITHUB_TOKEN") || l.contains("github.token")),
            "checkout and the publish step must not use GITHUB_TOKEN: {step:?}"
        );
    }
    let guard = publish_step
        .iter()
        .position(|l| l.contains("-z \"$GH_TOKEN\""))
        .expect("the publish step must refuse to run without the App token");
    let push = publish_step
        .iter()
        .position(|l| l.trim_start().starts_with("git push"))
        .expect("the publish step must push the badge branch");
    assert!(
        guard < push,
        "the publish step must check for the App token before `git push`"
    );
}
