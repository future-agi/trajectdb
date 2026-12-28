//! Behaviour of the `trajectdb-edge` command line tool on missing and streamed input.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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

#[test]
fn ingest_ndjson_stores_streamed_lines_before_eof() {
    let dir = TestDir::new("cli_stream");
    let path = dir.0.join("t.tedge");
    let wal = TrajectEdgeDb::wal_path_for(&path);
    let mut child = edge_cli()
        .args(["ingest-ndjson", "--wal"])
        .args([path.as_os_str(), "-".as_ref()])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .expect("start ingest");
    let mut stdin = child.stdin.take().expect("piped stdin");
    stdin.write_all(b"{\"model\":\"m\",\"latency_ms\":1}\n").expect("one line");
    stdin.flush().expect("flush");
    let deadline = Instant::now() + Duration::from_secs(15);
    let wal_len = || fs::metadata(&wal).map_or(0, |m| m.len());
    while wal_len() == 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    let stored = wal_len();
    let running = matches!(child.try_wait(), Ok(None));
    child.kill().expect("kill ingest");
    child.wait().expect("reap ingest");
    drop(stdin);
    assert!(running, "the ingest must still wait for input");
    assert!(stored > 0, "a streamed line must reach the WAL before the end of the input");
    let db = TrajectEdgeDb::open_persistent(&path).expect("reopen");
    assert_eq!(db.stats().spans, 1);
}

#[test]
fn ingest_ndjson_missing_input_creates_no_database() {
    let dir = TestDir::new("cli_no_input");
    for wal in [true, false] {
        let path = dir.0.join("new.tedge");
        let mut cmd = edge_cli();
        cmd.arg("ingest-ndjson");
        if wal {
            cmd.arg("--wal");
        }
        let out = cmd
            .arg(&path)
            .arg(dir.0.join("missing.ndjson"))
            .output()
            .expect("run ingest");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{stderr}");
        assert!(stderr.contains("missing.ndjson"), "{stderr}");
        assert!(!path.exists());
    }
}

#[test]
fn ingest_ndjson_reports_the_bad_line_and_the_stored_spans() {
    let dir = TestDir::new("cli_bad_line");
    let input = dir.0.join("in.ndjson");
    fs::write(&input, "{\"span_id\":\"a\"}\r\n\n{\"span_id\":\"b\"}\nnot json\n").expect("input");
    let with_wal = dir.0.join("wal.tedge");
    let out = edge_cli()
        .args(["ingest-ndjson", "--wal"])
        .args([&with_wal, &input])
        .output()
        .expect("run ingest");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("line 4") && stderr.contains("2 spans"), "{stderr}");
    let db = TrajectEdgeDb::open_persistent(&with_wal).expect("reopen");
    assert_eq!(db.stats().spans, 2);
    drop(db);

    // Without --wal the import stays all or nothing.
    let plain = dir.0.join("plain.tedge");
    let out = edge_cli()
        .arg("ingest-ndjson")
        .args([&plain, &input])
        .output()
        .expect("run ingest");
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(TrajectEdgeDb::open_file(&plain).expect("open").stats().spans, 0);

    // That also holds when an earlier run left a WAL file.
    let before = fs::read(TrajectEdgeDb::wal_path_for(&with_wal)).expect("WAL");
    let ingest = |input: &Path| {
        edge_cli()
            .arg("ingest-ndjson")
            .args([with_wal.as_path(), input])
            .output()
            .expect("run ingest")
    };
    assert_eq!(ingest(&input).status.code(), Some(1));
    assert_eq!(fs::read(TrajectEdgeDb::wal_path_for(&with_wal)).expect("WAL"), before);
    let good = dir.0.join("good.ndjson");
    fs::write(&good, "{\"span_id\":\"c\"}\n").expect("input");
    let out = ingest(&good);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let report = json::parse(&String::from_utf8_lossy(&out.stdout)).expect("JSON report");
    assert!(report.get("snapshot_bytes").and_then(JsonValue::as_i64).unwrap() > 0);
    let db = TrajectEdgeDb::open_persistent(&with_wal).expect("reopen");
    assert_eq!(db.sync_manifest().span_ids, ["a", "b", "c"]);
    drop(db);

    // CRLF line ends, blank lines and a last line without a line end are accepted.
    fs::write(&input, "{\"span_id\":\"a\"}\r\n\n{\"span_id\":\"b\"}").expect("input");
    for (path, wal) in [(dir.0.join("one.tedge"), true), (dir.0.join("two.tedge"), false)] {
        let mut cmd = edge_cli();
        cmd.arg("ingest-ndjson");
        if wal {
            cmd.arg("--wal");
        }
        let out = cmd.args([&path, &input]).output().expect("run ingest");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let report = json::parse(&String::from_utf8_lossy(&out.stdout)).expect("JSON report");
        assert_eq!(report.get("ingested").and_then(JsonValue::as_i64), Some(2));
    }
}
