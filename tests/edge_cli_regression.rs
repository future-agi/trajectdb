//! Behaviour of the `trajectdb-edge` command line tool on missing and streamed input.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use trajectdb::codec::json::{self, JsonValue};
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

fn edge_cli() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_trajectdb-edge"));
    cmd.env_remove("TRAJECTDB_EDGE_KEY_HEX").stdin(Stdio::null());
    cmd
}

fn checkpoint(path: &Path, key_file: Option<&Path>) -> Output {
    let mut cmd = edge_cli();
    if let Some(key_file) = key_file {
        cmd.arg("--encryption-key-file").arg(key_file);
    }
    cmd.arg("checkpoint").arg(path).output().expect("run checkpoint")
}

fn span(id: &str) -> EdgeSpan {
    EdgeSpan {
        trace_id: "run".into(),
        span_id: id.into(),
        ..Default::default()
    }
}

#[test]
fn checkpoint_on_a_missing_path_fails_and_creates_nothing() {
    let dir = TestDir::new("cli_missing");
    let key_file = dir.0.join("key.hex");
    fs::write(&key_file, "07".repeat(32)).expect("key file");
    let parent = dir.0.join("x");
    for key in [None, Some(key_file.as_path())] {
        let out = checkpoint(&parent.join("typo.tedge"), key);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{stderr}");
        assert!(out.stdout.is_empty());
        assert!(stderr.contains("typo.tedge"), "{stderr}");
        assert!(!parent.exists(), "a refused checkpoint must not create files");
    }
}

#[test]
fn checkpoint_still_accepts_snapshot_only_and_wal_databases() {
    let dir = TestDir::new("cli_checkpoint");
    let snapshot_only = dir.0.join("snapshot.tedge");
    let mut db = TrajectEdgeDb::new();
    db.ingest_span(span("first")).expect("ingest");
    db.save_file(&snapshot_only).expect("save");
    drop(db);
    let with_wal = dir.0.join("wal.tedge");
    let mut db = TrajectEdgeDb::open_persistent(&with_wal).expect("open");
    db.ingest_span(span("first")).expect("ingest");
    db.sync_wal().expect("sync");
    drop(db);

    for (path, recovered) in [(&snapshot_only, 0), (&with_wal, 1)] {
        let out = checkpoint(path, None);
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let report = json::parse(&String::from_utf8_lossy(&out.stdout)).expect("JSON report");
        assert_eq!(
            report.get("recovered_frames").and_then(JsonValue::as_i64),
            Some(recovered)
        );
        let db = TrajectEdgeDb::open_persistent(path).expect("reopen");
        assert_eq!(db.stats().spans, 1);
    }
}
