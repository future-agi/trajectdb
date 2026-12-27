//! Exercise the shipped CLI and its server-side backup/export path sandbox configuration.
use std::process::Command;

#[test]
fn backup_destination_sandbox_and_recovery_survive_restarts() {
    let output = Command::new("python3")
        .args([
            "tests/support/backup_paths.py",
            env!("CARGO_BIN_EXE_trajectdb"),
        ])
        .output()
        .expect("run local backup path sandbox fixture");
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
