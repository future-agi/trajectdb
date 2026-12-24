//! `scripts/build_edge_targets.sh wasm` with an older Binaryen `wasm-opt`.
//!
//! The script tries three `wasm-opt` candidates. The Ubuntu 24.04 `binaryen` package rejects the
//! last one (`Unknown option '--gufa'`), and under `set -euo pipefail` that aborted the whole
//! playground rebuild documented in `docs/playground.md`. A candidate the installed `wasm-opt`
//! rejects is now skipped (and its partial output removed); the others still run, and the size
//! budget is still checked before `docs/playground/` is replaced.
//!
//! The build script runs from a scratch copy whose `sdk/` is a symlink to the repository's, so the
//! test never writes into the checkout.

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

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
        "tra170-{tag}-{}-{nanos}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&dir).unwrap();
    Scratch(dir)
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

/// A `wasm-opt` that, like the Ubuntu 24.04 package, does not know `--gufa`: it writes a partial
/// output file and exits 1 for that candidate, and copies the input to the output otherwise.
const OLD_WASM_OPT: &str = r#"src=""
out=""
prev=""
gufa=0
for arg in "$@"; do
  if [ "$arg" = "--gufa" ]; then
    gufa=1
  fi
  if [ "$arg" = "-o" ]; then
    src="$prev"
  fi
  if [ "$prev" = "-o" ]; then
    out="$arg"
  fi
  prev="$arg"
done
if [ "$gufa" = 1 ]; then
  printf 'partial' > "$out"
  echo "Unknown option '--gufa'" >&2
  exit 1
fi
cp "$src" "$out""#;

#[test]
fn rebuild_skips_a_wasm_opt_candidate_the_installed_binaryen_rejects() {
    let dir = scratch("wasm-opt");
    let root = &dir.0;
    let bash = which("bash");

    let script = root.join("scripts/build_edge_targets.sh");
    fs::create_dir_all(root.join("scripts")).unwrap();
    fs::copy(repo().join("scripts/build_edge_targets.sh"), &script).unwrap();
    symlink(repo().join("sdk"), root.join("sdk")).unwrap();

    let bin = root.join("bin");
    let playground = root.join("docs/playground");
    fs::create_dir_all(&bin).unwrap();
    fs::create_dir_all(&playground).unwrap();
    // PATH holds only these tools plus the fixtures below, so the fixture `wasm-opt` is the one
    // the script finds even where a real Binaryen is installed.
    for name in [
        "bash", "dirname", "mkdir", "grep", "cp", "mv", "rm", "chmod", "wc", "tr", "gzip", "awk",
    ] {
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
    tool(&bin, &bash, "wasm-opt", OLD_WASM_OPT);
    let files = ["trajectdb.wasm", "trajectdb_wasm.mjs"];
    for file in files {
        fs::write(playground.join(file), "previous").unwrap();
    }

    let shipped = repo().join("sdk/wasm");
    let out = Command::new(bash.as_path())
        .arg(script.as_path())
        .arg("wasm")
        .current_dir(root)
        .env_clear()
        .env("PATH", bin.as_os_str())
        .env("CARGO_TARGET_DIR", "cargo out")
        .env("FIXTURE", shipped.join("trajectdb.wasm"))
        .output()
        .unwrap();
    let stdout = text(&out.stdout);

    assert!(
        out.status.success(),
        "a wasm-opt that rejects one candidate must not abort the rebuild: {}",
        describe(&out)
    );
    assert!(
        text(&out.stderr).contains("Unknown option '--gufa'"),
        "the fixture wasm-opt was not asked for the --gufa candidate: {}",
        describe(&out)
    );
    let skip = "  [skip] installed wasm-opt rejected --gufa --dae-optimizing -O1 --converge";
    assert!(stdout.contains(skip), "{}", describe(&out));
    // The candidates the installed wasm-opt accepts still run and are measured.
    for level in ["-O1", "-Oz"] {
        assert!(
            stdout.contains(&format!("post-opt ({level}): raw=")),
            "candidate {level} did not run: {}",
            describe(&out)
        );
    }
    // The size budget still gates the copy into docs/playground/.
    assert!(
        stdout.contains("playground trajectdb.wasm: raw="),
        "{}",
        describe(&out)
    );
    for file in files {
        assert_eq!(
            fs::read(playground.join(file)).unwrap(),
            fs::read(shipped.join(file)).unwrap(),
            "docs/playground/{file} must hold the checked candidate and SDK loader"
        );
    }
    // The rejected candidate's partial output is removed.
    let edge = root.join("cargo out/wasm32-unknown-unknown/edge");
    let leftovers: Vec<String> = fs::read_dir(&edge)
        .unwrap()
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.ends_with(".tmp"))
        .collect();
    assert!(
        leftovers.is_empty(),
        "temporary wasm-opt outputs left in {}: {leftovers:?}",
        edge.display()
    );
}
