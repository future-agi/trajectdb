//! Fixture tests for the GHCR single-owner workflow lint.
//!
//! `scripts/check_workflow_ghcr_owners.py` runs in the `container-and-k8s` CI job against
//! `.github/workflows`. These tests run the same script from the Rust suite:
//!
//! - On the live `.github/workflows` it must exit 0 and name `release.yml` as the only workflow
//!   that pushes `ghcr.io/<repo_lower>:<version>` and `ghcr.io/<repo_lower>:latest`. The `OK`
//!   lines show the lint parsed `release.yml`'s push step, so a lint that found no references at
//!   all cannot pass here.
//! - The `publish-private.yml` from 8391143878dd pushed the same two references from its own
//!   container job. Next to the live `release.yml` the lint must exit 1 and name both workflows
//!   for both references.
//!
//! The lint imports PyYAML. In the Rust gate, `python3` is the pinned test venv
//! (`tests/python/requirements-ci.txt` pins PyYAML); the container-and-k8s job runs the lint
//! with the runner's system `python3`. These tests use `python3` when it can import `yaml`,
//! otherwise `uv run --with pyyaml python3`, and fail rather than skip when neither works.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

const LINT: &str = "scripts/check_workflow_ghcr_owners.py";

/// Verbatim copy of `.github/workflows/publish-private.yml` at 8391143878dd.
const PUBLISH_PRIVATE_8391143878DD: &str =
    "tests/fixtures/ghcr_single_owner_workflows_8391143878dd/publish-private.yml";

/// Both references the release workflow pushes, as the lint normalizes them.
const RELEASE_REFS: [&str; 2] = [
    "ghcr.io/<repo_lower>:<version_tag>",
    "ghcr.io/<repo_lower>:latest",
];

fn repo_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

/// `python3` when it can import PyYAML, otherwise `uv run --with pyyaml python3`. Fails, rather
/// than skips, when neither is available.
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
        "{LINT} needs PyYAML: `python3 -c 'import yaml'` failed and uv is not on PATH"
    );
    let mut uv = Command::new("uv");
    uv.args(["run", "--with", "pyyaml", "python3"]);
    uv
}

fn run_lint(workflows_dir: &Path) -> Output {
    let root = repo_root();
    python_with_yaml()
        .arg(root.join(LINT))
        .arg(workflows_dir)
        .current_dir(root)
        .output()
        .unwrap_or_else(|e| panic!("start {LINT}: {e}"))
}

#[test]
fn live_workflows_have_release_yml_as_single_ghcr_owner() {
    let out = run_lint(&repo_root().join(".github/workflows"));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{LINT} must pass on .github/workflows\n--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}"
    );
    for r in RELEASE_REFS {
        let want = format!("OK: {r} -> release.yml");
        assert!(
            stdout.lines().any(|l| l == want),
            "{LINT} did not report `{want}` for .github/workflows\n--- stdout ---\n{stdout}\n\
             --- stderr ---\n{stderr}"
        );
    }
}

#[test]
fn lint_fails_on_8391143878dd_publish_private_next_to_release() {
    let root = repo_root();
    let dir = std::env::temp_dir().join(format!(
        "tdb_tra109_ghcr_lint_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    fs::copy(
        root.join(PUBLISH_PRIVATE_8391143878DD),
        dir.join("publish-private.yml"),
    )
    .unwrap_or_else(|e| panic!("copy {PUBLISH_PRIVATE_8391143878DD}: {e}"));
    fs::copy(
        root.join(".github/workflows/release.yml"),
        dir.join("release.yml"),
    )
    .unwrap_or_else(|e| panic!("copy .github/workflows/release.yml: {e}"));

    let out = run_lint(&dir);
    let _ = fs::remove_dir_all(&dir);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(1),
        "{LINT} must fail when the 8391143878dd publish-private.yml sits next to release.yml\n\
         --- stdout ---\n{stdout}\n--- stderr ---\n{stderr}"
    );
    // Exit 1 alone could be a Python error; require the conflict report for both references.
    for r in RELEASE_REFS {
        let want = format!(
            "ERROR: GHCR reference {r} can be pushed by multiple workflows: \
             publish-private.yml, release.yml"
        );
        assert!(
            stderr.lines().any(|l| l == want),
            "{LINT} did not report `{want}`\n--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}"
        );
    }
}
