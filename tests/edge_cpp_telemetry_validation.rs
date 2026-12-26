//! Compiled C++20 Edge SDK and ROS 2 recorder telemetry validation.
//! Requires a C++20 compiler rather than skipping when one is absent.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

struct ScratchDir(PathBuf);

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn find_cxx20_compiler() -> String {
    for candidate in ["clang++", "c++", "g++"] {
        if let Ok(out) = Command::new(candidate).arg("--version").output()
            && out.status.success()
        {
            return candidate.to_string();
        }
    }
    panic!("C++20 compiler (clang++, c++, or g++) is required to run C++ Edge SDK tests");
}

fn build_edge_cdylib_dir() -> &'static PathBuf {
    static LIB_DIR: OnceLock<PathBuf> = OnceLock::new();
    LIB_DIR.get_or_init(|| {
        let root = repo_root();
        let base_target = std::env::var_os("CARGO_TARGET_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| root.join("target"));
        let target_dir = base_target.join("edge-cpp-telemetry-e2e");
        let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
        let output = Command::new(&cargo)
            .current_dir(&root)
            .args([
                "build",
                "--locked",
                "--no-default-features",
                "--features",
                "edge",
                "--lib",
                "--target-dir",
            ])
            .arg(&target_dir)
            .output()
            .expect("spawn cargo build for edge cdylib");
        assert!(
            output.status.success(),
            "cargo build edge cdylib failed:\nSTDOUT:\n{}\nSTDERR:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        target_dir.join("debug")
    })
}

fn compile_and_run_cxx(
    cxx: &str,
    source_rel: &str,
    extra_args: &[&str],
    bin_path: &Path,
    expected_marker: &str,
) {
    let root = repo_root();
    let lib_dir = build_edge_cdylib_dir();
    let rpath_arg = format!("-Wl,-rpath,{}", lib_dir.display());

    let mut cmd = Command::new(cxx);
    cmd.current_dir(&root)
        .args(["-std=c++20", "-Wall", "-Wextra", "-Werror", "-Isdk/c", "-Isdk/cpp"])
        .args(extra_args)
        .arg(source_rel)
        .arg("-L")
        .arg(lib_dir)
        .args(["-ltrajectdb", &rpath_arg, "-o"])
        .arg(bin_path);
    let comp = cmd.output().expect("compile C++20 edge target");
    assert!(
        comp.status.success(),
        "C++20 compile failed for {source_rel}:\n{}",
        String::from_utf8_lossy(&comp.stderr)
    );

    let run = Command::new(bin_path)
        .env("LD_LIBRARY_PATH", lib_dir)
        .env("DYLD_LIBRARY_PATH", lib_dir)
        .output()
        .expect("run C++20 edge target");
    let stdout = String::from_utf8_lossy(&run.stdout);
    let stderr = String::from_utf8_lossy(&run.stderr);
    assert!(
        run.status.success(),
        "{source_rel} failed:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
    );
    assert!(
        stdout.contains(expected_marker),
        "{source_rel} output missing {expected_marker}:\n{stdout}"
    );
}

#[test]
fn cpp20_edge_sdk_and_ros2_recorder_reject_non_finite_telemetry() {
    let cxx = find_cxx20_compiler();
    let scratch = ScratchDir(std::env::temp_dir().join(format!(
        "tdb-cpp-telemetry-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    )));
    fs::create_dir_all(&scratch.0).unwrap();

    compile_and_run_cxx(
        &cxx,
        "sdk/cpp/test_cpp_edge.cpp",
        &[],
        &scratch.0.join("test_cpp_edge"),
        "ALL_CPP20_EDGE_E2E_PASSED",
    );
    compile_and_run_cxx(
        &cxx,
        "sdk/ros2/src/trajectdb_recorder_node.cpp",
        &["-DTRAJECTDB_ROS2_STANDALONE_TEST=1"],
        &scratch.0.join("test_ros2_recorder"),
        "ALL_ROS2_RECORDER_E2E_PASSED",
    );
}
