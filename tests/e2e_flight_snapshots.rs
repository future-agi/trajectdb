//! Shipped-binary Arrow Flight SQL snapshot and partitioning regression tests.
//!
//! Runs `tests/support/flight_snapshots.py` against `CARGO_BIN_EXE_trajectdb` using
//! real `pyarrow.flight` and `protobuf` clients.

use std::process::Command;

#[test]
fn flight_snapshots_opt_in_fanout_and_abort_stale_reads() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/support/flight_snapshots.py");
    // TRAJECTDB_TEST_PYTHON names an interpreter that already has pyarrow and protobuf; the Rust
    // gate workflow points it at its hash-pinned venv (tests/python/requirements-ci.txt). When it
    // is unset, the test uses uv's cached environment if uv is installed, else bare `python3`.
    let pinned = std::env::var("TRAJECTDB_TEST_PYTHON")
        .ok()
        .filter(|p| !p.is_empty());
    let mut python = if let Some(interpreter) = pinned {
        Command::new(interpreter)
    } else if Command::new("uv").arg("--version").output().is_ok() {
        let mut uv = Command::new("uv");
        uv.args(["run", "--offline", "--with", "pyarrow", "--with", "protobuf", "python3"]);
        uv
    } else {
        Command::new("python3")
    };
    let out = python
        .arg(script)
        .env("TRAJECTDB_BIN", bin)
        .env_remove("PYTHONOPTIMIZE")
        .output()
        .expect("spawn python3 for tests/support/flight_snapshots.py");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    print!("{stdout}");
    eprint!("{stderr}");
    assert!(
        out.status.success(),
        "TRA-269 flight_snapshots.py failed (status={:?}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
        out.status.code()
    );
}
