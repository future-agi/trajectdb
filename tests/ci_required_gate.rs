//! `.github/workflows/ci.yml` gates every protected branch through one aggregate check.
//!
//! The workflow must run on pull requests and pushes for `main` and `dev`, on `merge_group` and
//! on `workflow_dispatch`, with no path filters: a required check from a workflow that never
//! starts stays Pending. Its `ci-required` job must run with `if: always()` and list every other
//! job in `needs`, so a failed, skipped or cancelled job fails the single check a branch ruleset
//! requires. A job in that list must compile the fuzz targets, and the native-toolchain job must
//! run the native SDK tests that the main test job reports as ignored.
//!
//! The repository has no YAML parser among its dev-dependencies, so these tests read the
//! workflow as text and rely on its two-space indentation.

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

const AGGREGATOR: &str = "ci-required";

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn ci_workflow() -> String {
    let path = repo_root().join(".github/workflows/ci.yml");
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn is_top_level_key(line: &str) -> bool {
    !line.is_empty() && !line.starts_with(' ') && !line.starts_with('#')
}

/// A line at exactly two spaces of indentation that opens a mapping key, such as a job id.
fn is_second_level_key(line: &str) -> bool {
    line.starts_with("  ")
        && !line.starts_with("   ")
        && !line.trim_start().starts_with('#')
        && !line.trim_start().starts_with('-')
        && line.trim_end().ends_with(':')
}

/// The lines of the top-level block `key:` up to the next top-level key.
fn top_level_block<'a>(ci: &'a str, key: &str) -> Vec<&'a str> {
    let lines: Vec<&str> = ci.lines().collect();
    let header = format!("{key}:");
    let start = lines
        .iter()
        .position(|l| l.trim_end() == header)
        .unwrap_or_else(|| panic!("ci.yml has no top-level `{key}:`"));
    let end = lines[start + 1..]
        .iter()
        .position(|l| is_top_level_key(l))
        .map_or(lines.len(), |n| start + 1 + n);
    lines[start + 1..end].to_vec()
}

/// Every job id under `jobs:`.
fn job_ids(ci: &str) -> Vec<String> {
    top_level_block(ci, "jobs")
        .into_iter()
        .filter(|l| is_second_level_key(l))
        .map(|l| l.trim().trim_end_matches(':').to_string())
        .collect()
}

/// The lines of job `id`, from its header to the next job.
fn job_block<'a>(ci: &'a str, id: &str) -> Vec<&'a str> {
    let jobs = top_level_block(ci, "jobs");
    let header = format!("  {id}:");
    let start = jobs
        .iter()
        .position(|l| l.trim_end() == header)
        .unwrap_or_else(|| panic!("ci.yml has no job `{id}`"));
    let end = jobs[start + 1..]
        .iter()
        .position(|l| is_second_level_key(l))
        .map_or(jobs.len(), |n| start + 1 + n);
    jobs[start..end].to_vec()
}

/// The items of a one-line YAML flow list such as `branches: [main, dev]`.
fn flow_list(line: &str, key: &str) -> BTreeSet<String> {
    let value = line
        .trim()
        .strip_prefix(key)
        .and_then(|v| v.trim_start().strip_prefix(':'))
        .unwrap_or_else(|| panic!("expected `{key}: [...]`, found {line:?}"))
        .trim();
    let inner = value
        .strip_prefix('[')
        .and_then(|v| v.strip_suffix(']'))
        .unwrap_or_else(|| panic!("expected a one-line flow list for `{key}`, found {line:?}"));
    inner
        .split(',')
        .map(|item| item.trim().trim_matches(['"', '\'']).to_string())
        .filter(|item| !item.is_empty())
        .collect()
}

/// The branch list of trigger `event` in the `on:` block.
fn trigger_branches(on: &[&str], event: &str) -> BTreeSet<String> {
    let header = format!("  {event}:");
    let start = on
        .iter()
        .position(|l| l.trim_end() == header)
        .unwrap_or_else(|| panic!("ci.yml must trigger on `{event}`"));
    let branches = on[start + 1..]
        .iter()
        .take_while(|l| !is_second_level_key(l))
        .find(|l| l.trim_start().starts_with("branches:"))
        .unwrap_or_else(|| panic!("the `{event}` trigger must list its branches"));
    flow_list(branches, "branches")
}

#[test]
fn ci_runs_on_every_protected_branch_without_path_filters() {
    let ci = ci_workflow();
    let on = top_level_block(&ci, "on");
    for event in ["push", "pull_request"] {
        let branches = trigger_branches(&on, event);
        for branch in ["main", "dev"] {
            assert!(
                branches.contains(branch),
                "ci.yml `{event}` must include branch `{branch}`, found {branches:?}"
            );
        }
    }
    for event in ["merge_group", "workflow_dispatch"] {
        let header = format!("  {event}:");
        assert!(
            on.iter().any(|l| l.trim_end() == header),
            "ci.yml must trigger on `{event}`"
        );
    }
    for filter in ["paths:", "paths-ignore:", "branches-ignore:"] {
        assert!(
            !on.iter().any(|l| l.trim_start().starts_with(filter)),
            "ci.yml must not use `{filter}`: a required check from a workflow that does not start \
             stays Pending"
        );
    }
}

#[test]
fn ci_concurrency_cancels_only_pull_request_runs_and_keys_other_runs_by_commit() {
    let ci = ci_workflow();
    let concurrency = top_level_block(&ci, "concurrency");
    let value = |key: &str| {
        concurrency
            .iter()
            .find_map(|l| l.trim().strip_prefix(key))
            .unwrap_or_else(|| panic!("ci.yml concurrency must set `{key}`"))
            .to_string()
    };
    let cancel = value("cancel-in-progress:");
    assert!(
        cancel.contains("github.event_name == 'pull_request'"),
        "cancel-in-progress must be true only for pull requests, found {cancel:?}"
    );
    let group = value("group:");
    assert!(
        group.contains("github.event_name == 'pull_request'") && group.contains("github.sha"),
        "runs other than pull requests must get a group per commit (github.sha), so a newer \
         pending run never replaces an older commit's run; found {group:?}"
    );
}

#[test]
fn ci_required_needs_every_other_job_and_fails_unless_all_succeeded() {
    let ci = ci_workflow();
    let ids = job_ids(&ci);
    assert!(
        ids.len() >= 7,
        "expected at least 7 jobs in ci.yml, found {ids:?}; the job scan may be broken"
    );
    assert!(ids.iter().any(|id| id == AGGREGATOR), "ci.yml must define job `{AGGREGATOR}`");

    let block = job_block(&ci, AGGREGATOR);
    assert!(
        block.iter().any(|l| l.trim() == "if: always()"),
        "`{AGGREGATOR}` must run with `if: always()` so it reports when a dependency fails"
    );
    let needs_line = block
        .iter()
        .find(|l| l.trim_start().starts_with("needs:"))
        .unwrap_or_else(|| panic!("`{AGGREGATOR}` must list `needs`"));
    let needs = flow_list(needs_line, "needs");
    let others: BTreeSet<String> = ids.into_iter().filter(|id| id != AGGREGATOR).collect();
    assert_eq!(
        needs, others,
        "`{AGGREGATOR}` must need every other ci.yml job, so none can fail without failing it"
    );

    let body = block.join("\n");
    assert!(
        body.contains("toJSON(needs)") && body.contains(".result == \"success\""),
        "`{AGGREGATOR}` must fail unless every needed job's result is success (a skipped or \
         cancelled job is not)"
    );
}

#[test]
fn a_required_ci_job_type_checks_every_fuzz_target() {
    let ci = ci_workflow();
    let compiles_fuzz = |line: &&str| {
        let t = line.trim_start();
        t.starts_with("run: cargo check --manifest-path fuzz/Cargo.toml") && t.contains("--bins")
    };
    let fuzz_jobs: Vec<String> = job_ids(&ci)
        .into_iter()
        .filter(|id| job_block(&ci, id).iter().any(compiles_fuzz))
        .collect();
    assert!(
        !fuzz_jobs.is_empty(),
        "a ci.yml job must run `cargo check --manifest-path fuzz/Cargo.toml --bins`, so a src/ \
         change that breaks a fuzz target fails on the pull request"
    );
    let needs_line = job_block(&ci, AGGREGATOR)
        .into_iter()
        .find(|l| l.trim_start().starts_with("needs:"))
        .unwrap_or_else(|| panic!("`{AGGREGATOR}` must list `needs`"));
    let needs = flow_list(needs_line, "needs");
    assert!(
        fuzz_jobs.iter().any(|id| needs.contains(id)),
        "the fuzz compile job {fuzz_jobs:?} must be in `{AGGREGATOR}` needs {needs:?}"
    );
}

#[test]
fn native_job_runs_the_native_sdk_tests_ignored_by_the_main_job() {
    let ci = ci_workflow();
    let block = job_block(&ci, "native-edge-sdks");
    let filter = "e2e_v110_flight_iceberg_sdks_hardening::test_10";
    let run = block
        .iter()
        .find(|l| l.trim_start().starts_with("run: cargo test") && l.contains(filter))
        .unwrap_or_else(|| panic!("native-edge-sdks must run `cargo test ... {filter}`"));
    assert!(
        run.contains("-- --include-ignored"),
        "native-edge-sdks must pass --include-ignored so the Swift 6 and Kotlin JNI tests run: {}",
        run.trim()
    );
    assert!(
        block.iter().any(|l| l.trim() == "TRAJECTDB_REQUIRE_NATIVE_DRIVERS: \"1\""),
        "native-edge-sdks must keep TRAJECTDB_REQUIRE_NATIVE_DRIVERS=1 on its test step"
    );

    // The filter must keep matching: every split test starts with it, and the two tests that need
    // swiftc, kotlinc or java are #[ignore] with a reason.
    let path = repo_root().join("tests/e2e_v110_flight_iceberg_sdks_hardening.rs");
    let source =
        fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let lines: Vec<&str> = source.lines().collect();
    for (prefix, ignored) in [
        ("fn test_10a_", false),
        ("fn test_10b_", true),
        ("fn test_10c_", true),
        ("fn test_10d_", false),
    ] {
        let idx = lines
            .iter()
            .position(|l| l.starts_with(prefix))
            .unwrap_or_else(|| panic!("{} must define `{prefix}...`", path.display()));
        let attrs = &lines[idx.saturating_sub(3)..idx];
        assert!(attrs.contains(&"#[test]"), "`{prefix}...` must be a #[test]");
        let has_ignore = attrs.iter().any(|l| l.starts_with("#[ignore = \""));
        assert_eq!(
            has_ignore, ignored,
            "`{prefix}...` must {}be #[ignore = \"reason\"]",
            if ignored { "" } else { "not " }
        );
    }
    assert!(
        !lines.iter().any(|l| l.starts_with("fn test_10_")),
        "the combined test_10 must stay split by toolchain"
    );
}

/// The Studio browser test needs Chrome, and sdk-e2e deletes Chromium from its runner. The
/// studio-browser job runs that test on a runner that keeps the preinstalled Chrome, with Node 22
/// for the built-in WebSocket that `studio/tests_js/cdp.mjs` uses.
#[test]
fn studio_browser_job_runs_the_chrome_bigint_test() {
    let ci = ci_workflow();
    let block = job_block(&ci, "studio-browser");
    assert!(
        block
            .iter()
            .any(|l| l.trim() == "run: node studio/tests_js/test_studio_json_bigint.mjs"),
        "studio-browser must run studio/tests_js/test_studio_json_bigint.mjs"
    );
    assert!(
        block.iter().any(|l| l.trim() == "node-version: \"22\""),
        "studio-browser must use Node 22, whose built-in WebSocket cdp.mjs needs"
    );
    assert!(
        !block.iter().any(|l| l.contains("rm -rf")),
        "studio-browser must not delete files from the runner; the disk cleanup in other jobs \
         removes Chromium"
    );
}

/// windows-embedded passes `--nocapture` after `--` to cargo. Its steps run in Git Bash, as in
/// windows-build-and-unit-tests, so `--` reaches cargo unchanged.
#[test]
fn windows_embedded_job_runs_its_steps_in_git_bash() {
    let ci = ci_workflow();
    let block = job_block(&ci, "windows-embedded");
    let defaults = block
        .iter()
        .position(|l| l.trim_end() == "    defaults:")
        .expect("windows-embedded must set `defaults:`");
    let rest = &block[defaults + 1..];
    assert_eq!(
        rest.first().map(|l| l.trim_end()),
        Some("      run:"),
        "windows-embedded `defaults:` must hold `run:`"
    );
    assert!(
        rest[1..]
            .iter()
            .take_while(|l| l.starts_with("        "))
            .any(|l| l.trim() == "shell: bash"),
        "windows-embedded must default its run steps to `shell: bash`"
    );
    let shells: Vec<&str> = block
        .iter()
        .filter_map(|l| l.trim().strip_prefix("shell:"))
        .map(str::trim)
        .collect();
    assert!(
        shells.iter().all(|s| *s == "bash"),
        "no windows-embedded step may switch to another shell, found {shells:?}"
    );
    assert!(
        block
            .iter()
            .any(|l| l.contains("e2e_embedded_tdb_lock_portable:: -- --nocapture")),
        "windows-embedded must pass --nocapture to the portable lock tests after `--`"
    );
}

/// The growth and lock-hold bounds hold only in optimized builds, so Rust Gate runs their
/// integration tests again in release after the release latency gate.
#[test]
fn rust_gate_runs_the_oidc_timing_bounds_in_release() {
    let path = repo_root().join(".github/workflows/rust-gate.yml");
    let workflow =
        fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let step =
        "cargo test --locked --release --test suite_query e2e_oidc_onboarding_timing::";
    let runs = workflow
        .lines()
        .any(|l| l.trim_start().starts_with(step) && !l.contains("--skip"));
    assert!(runs, "rust-gate.yml must run `{step}` in release");
}

/// fuzz.yml keeps its path filter and is never a required check, but its pull request trigger
/// covers both protected branches, so a pull request into `dev` that changes a fuzz target gets the
/// short libFuzzer run before it merges. Its job id stays `fuzz`, which
/// `scripts/check_fuzz_matrix.py` reads as `jobs.fuzz.strategy.matrix.target`.
#[test]
fn fuzz_workflow_runs_on_pull_requests_into_main_and_dev() {
    let path = repo_root().join(".github/workflows/fuzz.yml");
    let fuzz =
        fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let lines: Vec<&str> = fuzz.lines().collect();

    let on_start = lines
        .iter()
        .position(|l| l.trim_end() == "on:")
        .expect("fuzz.yml must have a top-level `on:`");
    let pr_start = lines[on_start + 1..]
        .iter()
        .take_while(|l| !is_top_level_key(l))
        .position(|l| l.trim_end() == "  pull_request:")
        .map(|n| on_start + 1 + n)
        .expect("fuzz.yml must trigger on `pull_request`");
    let branches_line = lines[pr_start + 1..]
        .iter()
        .take_while(|l| !is_top_level_key(l) && !is_second_level_key(l))
        .find(|l| l.trim_start().starts_with("branches:"))
        .expect("the fuzz.yml `pull_request` trigger must list its branches");
    let branches = flow_list(branches_line, "branches");
    for branch in ["main", "dev"] {
        assert!(
            branches.contains(branch),
            "fuzz.yml `pull_request` must include branch `{branch}`, found {branches:?}"
        );
    }

    let jobs_start = lines
        .iter()
        .position(|l| l.trim_end() == "jobs:")
        .expect("fuzz.yml must have a top-level `jobs:`");
    assert!(
        lines[jobs_start + 1..]
            .iter()
            .take_while(|l| !is_top_level_key(l))
            .any(|l| l.trim_end() == "  fuzz:"),
        "fuzz.yml must keep the job id `fuzz`; scripts/check_fuzz_matrix.py reads \
         jobs.fuzz.strategy.matrix.target"
    );
}
