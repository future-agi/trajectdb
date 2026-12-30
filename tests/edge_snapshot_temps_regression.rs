//! Temporary snapshot files that a killed process leaves beside an edge database.

use std::fs;
use std::path::PathBuf;
#[cfg(unix)]
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use trajectdb::{EdgeSpan, TrajectEdgeDb};

struct TestDir(PathBuf);

impl TestDir {
    fn new(label: &str) -> Self {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let path = std::env::temp_dir()
            .join(format!("edge_{label}_{}_{stamp}", std::process::id()));
        fs::create_dir(&path).expect("create test directory");
        Self(path)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn open_removes_temp_files_left_by_a_killed_checkpoint() {
    let dir = TestDir::new("stale_temps");
    let path = dir.0.join("robot.tedge");
    let mut db = TrajectEdgeDb::open_persistent(&path).expect("open");
    db.ingest_span(EdgeSpan {
        trace_id: "run".into(),
        span_id: "first".into(),
        ..Default::default()
    })
    .expect("ingest");
    db.sync_wal().expect("sync");
    drop(db);

    let leftovers = [
        ".robot.tedge.tedge.tmp.1.0",
        ".robot.tedge.tedge.tmp.4242.7",
        ".other.tedge.tedge.tmp.1.0",
        ".robot.tedge.tedge.tmp.note",
        ".robot.tedge.tedge.tmp.1.",
        ".robot.tedge.tedge.tmp.1.2.3",
    ];
    for name in leftovers {
        fs::write(dir.0.join(name), b"partial").expect("leftover");
    }
    let db = TrajectEdgeDb::open_persistent(&path).expect("reopen");
    let left: Vec<&str> =
        leftovers.into_iter().filter(|name| dir.0.join(name).exists()).collect();
    assert_eq!(left, leftovers[2..], "only the files of this database are removed");
    assert_eq!(db.stats().spans, 1);

    // A standalone save cleans up for its own destination.
    let copy = dir.0.join("copy.tedge");
    let stale = dir.0.join(".copy.tedge.tedge.tmp.7.7");
    fs::write(&stale, b"partial").expect("leftover");
    db.save_file(&copy).expect("save a copy");
    assert!(!stale.exists());
    assert!(copy.exists());
}

#[cfg(unix)]
#[test]
fn first_open_survives_a_leftover_with_the_same_process_id() {
    const CHILD_DIR: &str = "EDGE_SNAPSHOT_TEMPS_CHILD_DIR";
    if let Some(dir) = std::env::var_os(CHILD_DIR) {
        // The first save of this process uses counter 0.
        let dir = PathBuf::from(dir);
        let pid = std::process::id();
        fs::write(dir.join(format!(".robot.tedge.tedge.tmp.{pid}.0")), b"partial")
            .expect("leftover");
        TrajectEdgeDb::open_persistent(dir.join("robot.tedge")).expect("first open");
        // A name that cannot be removed is skipped.
        for seq in 1..4 {
            fs::create_dir(dir.join(format!(".next.tedge.tedge.tmp.{pid}.{seq}")))
                .expect("occupied name");
        }
        TrajectEdgeDb::open_persistent(dir.join("next.tedge")).expect("second open");
        return;
    }
    let dir = TestDir::new("same_pid");
    let name = "first_open_survives_a_leftover_with_the_same_process_id";
    let exact = match module_path!().split_once("::") {
        Some((_, mod_path)) => format!("{mod_path}::{name}"),
        None => name.to_string(),
    };
    let status = Command::new(std::env::current_exe().expect("test executable"))
        .args(["--exact", &exact])
        .env(CHILD_DIR, &dir.0)
        .status()
        .expect("run child");
    assert!(status.success());
    assert!(dir.0.join("next.tedge").exists(), "the child ran the test body");
}
