//! Fixture tests for the GitHub Release asset owner lint ( B).
//!
//! `scripts/check_workflow_release_assets.py` runs in the `container-and-k8s` CI job against
//! `.github/workflows`. These tests run the same script from the Rust suite:
//!
//! - On the live `.github/workflows` it must exit 0, name `release.yml` job `github-release`
//!   as the only Release writer, and name the job that builds the Python SDK wheel and sdist
//!   into an artifact that `github-release` downloads. Before this fix
//!   `publish-private.yml` also uploaded to the Release (after a 15-minute poll that exited 0
//!   without attaching), so the live check exited 1.
//! - The `publish-private.yml` from 8391143878dd attached the wheel only when the Release
//!   already existed. Next to the live `release.yml` the lint must exit 1 and name both
//!   workflows.
//! - The live `release.yml` with the SDK job dropped from `github-release`'s `needs` must exit 1
//!   with the missing-SDK message, so a Release that ships without the wheel cannot pass.
//! - The live `release.yml` with the Release job's download moved from `artifacts` (which its
//!   `files: artifacts/*` attaches) to `sdk-out` must exit 1 with the not-attached message: the
//!   job still needs the SDK build and downloads its artifact, but the wheel never reaches the
//!   Release.
//!
//! The lint imports PyYAML. CI runs it with the runner's system `python3`, which is the
//! interpreter these tests use when it has the module.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const LINT: &str = "scripts/check_workflow_release_assets.py";

/// Verbatim copy of `.github/workflows/publish-private.yml` at 8391143878dd ( fixture).
const PUBLISH_PRIVATE_8391143878DD: &str =
    "tests/fixtures/ghcr_single_owner_workflows_8391143878dd/publish-private.yml";

/// The `needs` line of the live `github-release` job, and the same line without the SDK job.
const RELEASE_NEEDS: &str =
    "needs: [build-binaries, build-edge-wasm, publish-container, build-python-sdk]";
const RELEASE_NEEDS_WITHOUT_SDK: &str =
    "needs: [build-binaries, build-edge-wasm, publish-container]";

/// The download target of the live `github-release` job, whose `files: artifacts/*` attaches
/// it, and the same download moved to a directory that `files` does not cover.
const RELEASE_DOWNLOAD_PATH: &str = "path: artifacts\n";
const RELEASE_DOWNLOAD_PATH_UNATTACHED: &str = "path: sdk-out\n";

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

fn scratch_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tdb_tra162_release_assets_{tag}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn live_release_yml() -> String {
    let path = repo_root().join(".github/workflows/release.yml");
    fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

#[test]
fn live_workflows_attach_python_sdk_only_from_release_yml() {
    let out = run_lint(&repo_root().join(".github/workflows"));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{LINT} must pass on .github/workflows\n--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}"
    );
    for want in [
        "OK: GitHub Release assets -> release.yml job github-release",
        "OK: Python SDK wheel & sdist -> release.yml job build-python-sdk \
         (artifact release-python-sdk)",
    ] {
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
    let dir = scratch_dir("two_owners");
    fs::copy(
        root.join(PUBLISH_PRIVATE_8391143878DD),
        dir.join("publish-private.yml"),
    )
    .unwrap_or_else(|e| panic!("copy {PUBLISH_PRIVATE_8391143878DD}: {e}"));
    fs::write(dir.join("release.yml"), live_release_yml()).unwrap();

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
    // Exit 1 alone could be a Python error; require the conflict report naming both workflows.
    let want = "ERROR: GitHub Release assets can be created or uploaded by multiple workflows: \
                publish-private.yml, release.yml";
    assert!(
        stderr.lines().any(|l| l == want),
        "{LINT} did not report `{want}`\n--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}"
    );
}

#[test]
fn lint_fails_when_release_job_does_not_need_the_sdk_build() {
    let live = live_release_yml();
    assert_eq!(
        live.matches(RELEASE_NEEDS).count(),
        1,
        "release.yml must contain `{RELEASE_NEEDS}` exactly once (github-release job)"
    );
    let dir = scratch_dir("no_sdk");
    fs::write(
        dir.join("release.yml"),
        live.replace(RELEASE_NEEDS, RELEASE_NEEDS_WITHOUT_SDK),
    )
    .unwrap();

    let out = run_lint(&dir);
    let _ = fs::remove_dir_all(&dir);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(1),
        "{LINT} must fail when github-release does not depend on the SDK build job\n\
         --- stdout ---\n{stdout}\n--- stderr ---\n{stderr}"
    );
    let want = "ERROR: release.yml job github-release creates the GitHub Release but does not \
                attach the Python SDK: no job in its needs builds sdk/python and uploads \
                sdk/python/dist as an artifact it downloads";
    assert!(
        stderr.lines().any(|l| l == want),
        "{LINT} did not report `{want}`\n--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}"
    );
}

#[test]
fn lint_fails_when_release_files_do_not_cover_the_sdk_download() {
    let live = live_release_yml();
    assert_eq!(
        live.matches(RELEASE_DOWNLOAD_PATH).count(),
        1,
        "release.yml must contain `{RELEASE_DOWNLOAD_PATH}` exactly once (github-release job)"
    );
    let dir = scratch_dir("sdk_not_attached");
    fs::write(
        dir.join("release.yml"),
        live.replace(RELEASE_DOWNLOAD_PATH, RELEASE_DOWNLOAD_PATH_UNATTACHED),
    )
    .unwrap();

    let out = run_lint(&dir);
    let _ = fs::remove_dir_all(&dir);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(1),
        "{LINT} must fail when github-release downloads the SDK where its files glob does not \
         look\n--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}"
    );
    let want = "ERROR: release.yml job github-release downloads the Python SDK from job \
                build-python-sdk (artifact release-python-sdk) to sdk-out but no later \
                softprops/action-gh-release step has a files glob that matches its wheel and \
                sdist there";
    assert!(
        stderr.lines().any(|l| l == want),
        "{LINT} did not report `{want}`\n--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}"
    );
}
