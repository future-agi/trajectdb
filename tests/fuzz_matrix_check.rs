//! `scripts/check_fuzz_matrix.py` must keep three lists of libFuzzer targets equal: the
//! sources in `fuzz/fuzz_targets/`, the `[[bin]]` names in `fuzz/Cargo.toml` (what
//! `cargo fuzz run <name>` builds) and `matrix.target` in `.github/workflows/fuzz.yml` (what the
//! nightly job runs). CI runs the script only against the real tree, so these tests also plant
//! each kind of drift in a scratch tree and check both the exit status and the reported reason.
//!
//! The script imports PyYAML. In the Rust gate, `python3` is the pinned test venv
//! (`tests/python/requirements-ci.txt` pins PyYAML); the container-and-k8s job runs the script
//! with the runner's system `python3`. These tests use `python3` when it can import `yaml`,
//! otherwise `uv run --with pyyaml python3`, and fail rather than skip when neither works.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

const SCRIPT: &str = "scripts/check_fuzz_matrix.py";

static FIXTURE_SEQ: AtomicUsize = AtomicUsize::new(0);

/// A scratch repository root holding only the three files the script reads.
struct FuzzTree {
    root: PathBuf,
}

impl FuzzTree {
    /// `sources` are the `fuzz/fuzz_targets/<name>.rs` files, `bins` the `(name, path)` of each
    /// `[[bin]]` in `fuzz/Cargo.toml` and `matrix` the `matrix.target` list in `fuzz.yml`.
    fn new(label: &str, sources: &[&str], bins: &[(&str, &str)], matrix: &[&str]) -> Self {
        let root = std::env::temp_dir().join(format!(
            "tdb_tra107_{label}_{}_{}",
            std::process::id(),
            FIXTURE_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&root);

        let targets = root.join("fuzz").join("fuzz_targets");
        fs::create_dir_all(&targets).unwrap();
        for source in sources {
            fs::write(targets.join(format!("{source}.rs")), "#![no_main]\n").unwrap();
        }

        let mut cargo = String::from(
            "[package]\nname = \"fixture-fuzz\"\nversion = \"0.0.0\"\n\n[workspace]\n\n\
             [dependencies]\nlibfuzzer-sys = \"0.4\"\n",
        );
        for (name, path) in bins {
            cargo.push_str(&format!(
                "\n[[bin]]\nname = \"{name}\"\npath = \"{path}\"\ntest = false\ndoc = false\n\
                 bench = false\n"
            ));
        }
        fs::write(root.join("fuzz").join("Cargo.toml"), cargo).unwrap();

        let workflows = root.join(".github").join("workflows");
        fs::create_dir_all(&workflows).unwrap();
        let mut workflow = String::from(
            "name: fixture\njobs:\n  fuzz:\n    runs-on: ubuntu-latest\n    strategy:\n      \
             matrix:\n        target:\n",
        );
        for target in matrix {
            workflow.push_str(&format!("          - {target}\n"));
        }
        fs::write(workflows.join("fuzz.yml"), workflow).unwrap();

        FuzzTree { root }
    }
}

impl Drop for FuzzTree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// `python3` when it can import PyYAML, otherwise `uv run --with pyyaml python3`.
fn python_with_yaml() -> Command {
    let system_has_yaml = Command::new("python3")
        .args(["-c", "import yaml"])
        .output()
        .is_ok_and(|o| o.status.success());
    if system_has_yaml {
        return Command::new("python3");
    }
    let has_uv = Command::new("uv")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    assert!(
        has_uv,
        "{SCRIPT} needs PyYAML: `python3 -c 'import yaml'` failed and uv is not on PATH"
    );
    let mut uv = Command::new("uv");
    uv.args(["run", "--with", "pyyaml", "python3"]);
    uv
}

fn run_check(root: &Path) -> Output {
    python_with_yaml()
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join(SCRIPT))
        .current_dir(root)
        .output()
        .unwrap_or_else(|err| panic!("start python3 {SCRIPT}: {err}"))
}

fn describe(output: &Output) -> String {
    format!(
        "{}\n--- stdout ---\n{}\n--- stderr ---\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn assert_passes(root: &Path) {
    let output = run_check(root);
    assert!(
        output.status.success(),
        "{SCRIPT} must pass in {}: {}",
        root.display(),
        describe(&output)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("OK: "),
        "{SCRIPT} passed in {} without its OK line: {}",
        root.display(),
        describe(&output)
    );
}

/// Exit status 1 alone would also accept a Python traceback, so the reported reason must match.
fn assert_rejects(root: &Path, reasons: &[&str]) {
    let output = run_check(root);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(1),
        "{SCRIPT} must reject the drift in {}: {}",
        root.display(),
        describe(&output)
    );
    for reason in reasons {
        assert!(
            stderr.contains("ERROR: ") && stderr.contains(reason),
            "{SCRIPT} must report {reason:?}: {}",
            describe(&output)
        );
    }
}

#[test]
fn fuzz_matrix_check_passes_on_the_repository_and_on_a_consistent_tree() {
    assert_passes(Path::new(env!("CARGO_MANIFEST_DIR")));

    let tree = FuzzTree::new(
        "consistent",
        &["fuzz_alpha", "fuzz_beta"],
        &[
            ("fuzz_alpha", "fuzz_targets/fuzz_alpha.rs"),
            ("fuzz_beta", "fuzz_targets/fuzz_beta.rs"),
        ],
        &["fuzz_beta", "fuzz_alpha"],
    );
    assert_passes(&tree.root);
}

#[test]
fn fuzz_matrix_check_rejects_a_bin_not_named_after_its_file() {
    // The matrix lists exactly the source files, which is all the earlier check compared. But
    // Cargo builds fuzz_beta.rs as `fuzz_beta_v2`, so the nightly `cargo fuzz run fuzz_beta`
    // has no target to run.
    let tree = FuzzTree::new(
        "renamed_bin",
        &["fuzz_alpha", "fuzz_beta"],
        &[
            ("fuzz_alpha", "fuzz_targets/fuzz_alpha.rs"),
            ("fuzz_beta_v2", "fuzz_targets/fuzz_beta.rs"),
        ],
        &["fuzz_alpha", "fuzz_beta"],
    );
    assert_rejects(
        &tree.root,
        &[
            "[[bin]] 'fuzz_beta_v2' builds 'fuzz_targets/fuzz_beta.rs'",
            "named after its file",
        ],
    );
}

#[test]
fn fuzz_matrix_check_rejects_a_source_file_without_a_bin() {
    // fuzz_gamma.rs is on disk and in the matrix, so the earlier check passed, but no [[bin]]
    // builds it.
    let tree = FuzzTree::new(
        "missing_bin",
        &["fuzz_alpha", "fuzz_gamma"],
        &[("fuzz_alpha", "fuzz_targets/fuzz_alpha.rs")],
        &["fuzz_alpha", "fuzz_gamma"],
    );
    assert_rejects(
        &tree.root,
        &["[[bin]] names does not match", "missing=['fuzz_gamma']"],
    );
}

#[test]
fn fuzz_matrix_check_rejects_a_bin_whose_source_file_is_missing() {
    let tree = FuzzTree::new(
        "missing_source",
        &["fuzz_alpha"],
        &[
            ("fuzz_alpha", "fuzz_targets/fuzz_alpha.rs"),
            ("fuzz_beta", "fuzz_targets/fuzz_beta.rs"),
        ],
        &["fuzz_alpha", "fuzz_beta"],
    );
    assert_rejects(
        &tree.root,
        &["[[bin]] 'fuzz_beta' path 'fuzz_targets/fuzz_beta.rs' does not exist"],
    );
}

#[test]
fn fuzz_matrix_check_rejects_a_target_missing_from_the_matrix() {
    let tree = FuzzTree::new(
        "missing_matrix_entry",
        &["fuzz_alpha", "fuzz_beta"],
        &[
            ("fuzz_alpha", "fuzz_targets/fuzz_alpha.rs"),
            ("fuzz_beta", "fuzz_targets/fuzz_beta.rs"),
        ],
        &["fuzz_alpha"],
    );
    assert_rejects(
        &tree.root,
        &["fuzz.yml matrix does not match", "missing=['fuzz_beta']"],
    );
}
