//! Shut down only the temporary server spawned by the test. SIGKILL on the
//! postmaster leaves SysV shared memory behind, eventually breaking initdb.
use std::path::Path;
use std::process::{Child, Command};

pub fn stop(child: &mut Child, pg_ctl: &Path, data: &Path) {
    if matches!(child.try_wait(), Ok(Some(_))) {
        return;
    }
    let stopped = Command::new(pg_ctl)
        .arg("-D")
        .arg(data)
        .args(["stop", "-m", "fast", "-w", "-t", "10"])
        .output()
        .is_ok_and(|output| output.status.success());
    if !stopped {
        let _ = child.kill();
    }
    let _ = child.wait();
}
