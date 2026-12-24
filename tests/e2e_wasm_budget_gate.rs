//! the edge WASM size gate in `scripts/build_edge_targets.sh` and the Node E2E runner.
//!
//! - A rejection reports both the raw and the gzip size, whichever limit failed, and an empty
//!   artifact is rejected.
//! - A gzip step that prints nothing fails the check instead of passing the gzip limit with no
//!   measurement.
//! - A plain Cargo build (no Binaryen `wasm-opt`) is size-checked before either playground file
//!   is replaced, and a failure leaves both files as they were.
//! - `sdk/wasm/test_wasm_e2e.mjs` prints the file it selected and both sizes before it rejects
//!   one, so a runner-local `TRAJECTDB_WASM_PATH` that overrides the argument shows in the log.
//!
//! The build script runs from a scratch copy whose `sdk/` is a symlink to the repository's, so no
//! test writes into the checkout.

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// 620 KiB of zeros: above the 600 KiB raw limit, far below the 215 KiB gzip limit once gzipped.
const OVERSIZE_RAW: usize = 620 * 1024;
const RAW_LIMIT: u64 = 600 * 1024;
const GZIP_LIMIT: u64 = 215 * 1024;

/// Removes a scratch directory when the test ends. `fs::remove_dir_all` deletes the `sdk`
/// symlink itself and never follows it into the repository.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn scratch(tag: &str) -> Scratch {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "tra176-{tag}-{}-{nanos}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&dir).unwrap();
    Scratch(dir)
}

/// Lays out a scratch checkout under `root`: a copy of the build script, with `sdk/` symlinked
/// to the repository's. Returns the copied script.
fn checkout(root: &Path) -> PathBuf {
    let script = root.join("scripts/build_edge_targets.sh");
    fs::create_dir_all(root.join("scripts")).unwrap();
    fs::copy(repo().join("scripts/build_edge_targets.sh"), &script).unwrap();
    symlink(repo().join("sdk"), root.join("sdk")).unwrap();
    script
}

/// Absolute path of an executable on the test's PATH.
fn which(name: &str) -> PathBuf {
    let out = Command::new("bash")
        .args(["-c", "command -v \"$1\"", "which", name])
        .output()
        .unwrap_or_else(|err| panic!("start bash to locate {name}: {err}"));
    let path = text(&out.stdout).trim().to_owned();
    assert!(
        out.status.success() && path.starts_with('/'),
        "{name} is not an executable on PATH: {path:?}"
    );
    PathBuf::from(path)
}

/// Writes an executable fixture tool that runs `body` under `bash`.
fn tool(dir: &Path, bash: &Path, name: &str, body: &str) {
    let path = dir.join(name);
    fs::write(&path, format!("#!{}\nset -eu\n{body}\n", bash.display())).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn describe(out: &Output) -> String {
    format!(
        "status {}\n--- stdout ---\n{}\n--- stderr ---\n{}",
        out.status,
        text(&out.stdout),
        text(&out.stderr)
    )
}

/// The gzip byte count in a size report such as `gzip=1234 B <= 215 KiB`.
fn gzip_measurement(report: &str) -> Option<u64> {
    let rest = report.split_once("gzip=")?.1;
    let end = rest.find(|c: char| !c.is_ascii_digit())?;
    if !rest[end..].starts_with(" B") {
        return None;
    }
    rest[..end].parse().ok()
}

#[test]
fn rejection_reports_raw_and_gzip_sizes_for_either_limit() {
    let dir = scratch("check");
    let script = checkout(&dir.0);
    let bash = which("bash");
    let check = |file: &Path, path: Option<&std::ffi::OsStr>| {
        let mut cmd = Command::new(bash.as_path());
        cmd.arg(script.as_path())
            .arg("--check-wasm")
            .arg(file)
            .env_remove("WASM_MAX_RAW_BYTES")
            .env_remove("WASM_MAX_GZIP_BYTES");
        if let Some(path) = path {
            cmd.env("PATH", path);
        }
        cmd.output().unwrap()
    };

    // Raw overflow: the gzip size is still measured and reported.
    let large = dir.0.join("large.wasm");
    fs::write(&large, vec![0u8; OVERSIZE_RAW]).unwrap();
    let out = check(&large, None);
    let stderr = text(&out.stderr);
    assert!(!out.status.success(), "{}", describe(&out));
    assert!(
        stderr.contains("shipped trajectdb.wasm raw=634880 B exceeds 600 KiB"),
        "{}",
        describe(&out)
    );
    assert!(
        gzip_measurement(&stderr).is_some_and(|gzip| gzip > 0 && gzip <= GZIP_LIMIT),
        "a raw rejection must still report the gzip size: {}",
        describe(&out)
    );

    // Gzip overflow below the raw limit: the raw size is reported next to it.
    let mut seed: u32 = 1;
    let noisy: Vec<u8> = (0..230 * 1024)
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed as u8
        })
        .collect();
    let noisy_len = noisy.len() as u64;
    assert!(noisy_len < RAW_LIMIT && noisy_len > GZIP_LIMIT);
    let incompressible = dir.0.join("incompressible.wasm");
    fs::write(&incompressible, noisy).unwrap();
    let out = check(&incompressible, None);
    let stderr = text(&out.stderr);
    assert!(!out.status.success(), "{}", describe(&out));
    assert!(
        stderr.contains(&format!("raw={noisy_len} B <= 600 KiB")),
        "a gzip rejection must still report the raw size: {}",
        describe(&out)
    );
    assert!(
        gzip_measurement(&stderr).is_some_and(|gzip| gzip > GZIP_LIMIT)
            && stderr.contains("exceeds 215 KiB"),
        "{}",
        describe(&out)
    );

    // An empty artifact passes neither limit's purpose.
    let empty = dir.0.join("empty.wasm");
    fs::write(&empty, b"").unwrap();
    let out = check(&empty, None);
    assert!(!out.status.success(), "{}", describe(&out));
    assert!(
        text(&out.stderr).contains("raw=0 B is empty"),
        "{}",
        describe(&out)
    );

    // The shipped SDK module passes and its report names both sizes.
    let shipped = repo().join("sdk/wasm/trajectdb.wasm");
    let out = check(&shipped, None);
    let stdout = text(&out.stdout);
    assert!(out.status.success(), "{}", describe(&out));
    assert!(
        stdout.contains("shipped trajectdb.wasm: raw=")
            && stdout.contains("<= 600 KiB, gzip=")
            && stdout.contains("<= 215 KiB"),
        "{}",
        describe(&out)
    );

    // A gzip that exits 0 without output must not let the same module pass unmeasured.
    let fake = dir.0.join("fake-bin");
    fs::create_dir_all(&fake).unwrap();
    tool(&fake, &bash, "gzip", "exit 0");
    let inherited = std::env::var_os("PATH").unwrap_or_default();
    let path =
        std::env::join_paths(std::iter::once(fake).chain(std::env::split_paths(&inherited)))
            .unwrap();
    let out = check(&shipped, Some(path.as_os_str()));
    assert!(!out.status.success(), "{}", describe(&out));
    assert!(
        text(&out.stderr).contains("shipped trajectdb.wasm size check produced no measurements"),
        "{}",
        describe(&out)
    );
}

#[test]
fn plain_cargo_build_is_checked_before_either_playground_file_is_replaced() {
    let dir = scratch("plain");
    let root = &dir.0;
    let script = checkout(root);
    let bash = which("bash");
    let bin = root.join("bin");
    let playground = root.join("docs/playground");
    fs::create_dir_all(&bin).unwrap();
    fs::create_dir_all(&playground).unwrap();
    // PATH holds only these tools, so the no-Binaryen branch runs even where wasm-opt is installed.
    for name in ["bash", "dirname", "mkdir", "grep", "cp", "chmod", "wc", "tr", "gzip", "awk"] {
        symlink(which(name), bin.join(name)).unwrap();
    }
    tool(&bin, &bash, "rustup", "echo wasm32-unknown-unknown");
    tool(
        &bin,
        &bash,
        "cargo",
        "dir=\"$CARGO_TARGET_DIR/wasm32-unknown-unknown/edge\"\n\
         mkdir -p \"$dir\"\n\
         cp \"$FIXTURE\" \"$dir/trajectdb.wasm\"",
    );
    let files = ["trajectdb.wasm", "trajectdb_wasm.mjs"];
    for file in files {
        fs::write(playground.join(file), "previous").unwrap();
    }
    // A relative target directory with a space, resolved from the scratch checkout.
    let build = |fixture: &Path| {
        Command::new(bash.as_path())
            .arg(script.as_path())
            .arg("wasm")
            .current_dir(root)
            .env_clear()
            .env("PATH", bin.as_os_str())
            .env("CARGO_TARGET_DIR", "cargo out")
            .env("FIXTURE", fixture)
            .output()
            .unwrap()
    };

    let large = root.join("large.wasm");
    fs::write(&large, vec![0u8; OVERSIZE_RAW]).unwrap();
    let bad = build(&large);
    let stderr = text(&bad.stderr);
    assert!(!bad.status.success(), "{}", describe(&bad));
    assert!(
        text(&bad.stdout).contains("optional wasm-opt (Binaryen) not installed"),
        "{}",
        describe(&bad)
    );
    assert!(
        stderr.contains("playground trajectdb.wasm raw=634880 B exceeds 600 KiB")
            && gzip_measurement(&stderr).is_some(),
        "{}",
        describe(&bad)
    );
    for file in files {
        assert_eq!(
            fs::read_to_string(playground.join(file)).unwrap(),
            "previous",
            "a rejected build replaced docs/playground/{file}"
        );
    }

    let shipped = repo().join("sdk/wasm");
    let ok = build(&shipped.join("trajectdb.wasm"));
    assert!(ok.status.success(), "{}", describe(&ok));
    assert!(
        text(&ok.stdout).contains("playground trajectdb.wasm: raw="),
        "{}",
        describe(&ok)
    );
    for file in files {
        assert_eq!(
            fs::read(playground.join(file)).unwrap(),
            fs::read(shipped.join(file)).unwrap(),
            "docs/playground/{file} must hold the checked candidate and SDK loader"
        );
    }
}

#[test]
fn node_e2e_prints_the_selected_file_and_both_sizes_before_rejecting_it() {
    if !Command::new("node")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        // Panics under TDB_STRICT_SKIPS=1 (CI); otherwise prints a skip line.
        crate::require::require_or_skip(
            crate::require::Capability::Node,
            "node is not on PATH, so sdk/wasm/test_wasm_e2e.mjs cannot run",
        );
        return;
    }
    let dir = scratch("node");
    let large = dir.0.join("large.wasm");
    fs::write(&large, vec![0u8; OVERSIZE_RAW]).unwrap();
    let runner = repo().join("sdk/wasm/test_wasm_e2e.mjs");
    let shipped = repo().join("sdk/wasm/trajectdb.wasm");
    let expected_input = format!("WASM input {}", large.display());

    // The argument selects the file when TRAJECTDB_WASM_PATH is unset.
    let by_argument = Command::new("node")
        .arg(runner.as_path())
        .arg(large.as_path())
        .current_dir(repo())
        .env_remove("TRAJECTDB_WASM_PATH")
        .output()
        .unwrap();
    // TRAJECTDB_WASM_PATH wins over the argument; the log must name the file actually checked.
    let by_variable = Command::new("node")
        .arg(runner.as_path())
        .arg(shipped.as_path())
        .current_dir(repo())
        .env("TRAJECTDB_WASM_PATH", large.as_os_str())
        .output()
        .unwrap();
    for out in [by_argument, by_variable] {
        let stdout = text(&out.stdout);
        let stderr = text(&out.stderr);
        assert!(!out.status.success(), "{}", describe(&out));
        assert!(
            stdout.contains(&expected_input) && stdout.contains("WASM size raw=634880 B, gzip="),
            "{}",
            describe(&out)
        );
        assert!(
            stderr.contains("WASM raw size 634880 B must be <= 614400 B")
                && stderr.contains("measured raw=634880 B, gzip="),
            "{}",
            describe(&out)
        );
    }
}
