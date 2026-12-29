//! `trajectdb-edge` refuses arguments it would otherwise ignore, before it opens or creates a file.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "edge_cli_args_{tag}_{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        for (i, name) in ["a", "b"].iter().enumerate() {
            let line = format!(
                "{{\"trace_id\":\"{:032x}\",\"span_id\":\"{:016x}\",\"name\":\"{name}\",\"start_ns\":1,\"end_ns\":2}}\n",
                i + 1,
                i + 1
            );
            std::fs::write(dir.join(format!("{name}.ndjson")), line).unwrap();
        }
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn edge(dir: &Path, args: &[&str], stdin: Option<&[u8]>) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_trajectdb-edge"))
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    // A refused call exits without reading its input.
    let _ = input.write_all(stdin.unwrap_or_default());
    drop(input);
    child.wait_with_output().unwrap()
}

fn assert_refused(out: &Output, names: &str) {
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains(names), "{stderr}");
    assert!(stderr.contains("usage:"), "{stderr}");
    assert!(!String::from_utf8_lossy(&out.stdout).contains("\"ingested\""));
}

fn assert_no_database(dir: &Path, name: &str) {
    for suffix in ["", ".wal", ".lock"] {
        let path = dir.join(format!("{name}{suffix}"));
        assert!(!path.exists(), "{} must not exist", path.display());
    }
}

#[test]
fn ingest_ndjson_refuses_extra_input_files_and_unknown_flags() {
    let t = Scratch::new("extra");
    let extra = ["ingest-ndjson", "--wal", "t.tedge", "a.ndjson", "b.ndjson"];
    assert_refused(&edge(&t.0, &extra, None), "b.ndjson");
    let extra = ["ingest-ndjson", "t.tedge", "a.ndjson", "b.ndjson"];
    assert_refused(&edge(&t.0, &extra, None), "b.ndjson");
    let flag = ["ingest-ndjson", "t.tedge", "a.ndjson", "--sync"];
    assert_refused(&edge(&t.0, &flag, None), "--sync");
    assert_no_database(&t.0, "t.tedge");
}

#[test]
fn single_input_still_works_and_siblings_check_their_argument_count() {
    let t = Scratch::new("siblings");
    let ok = |args: &[&str], stdin: Option<&[u8]>| -> String {
        let out = edge(&t.0, args, stdin);
        assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    assert!(ok(&["ingest-ndjson", "t.tedge", "a.ndjson"], None).contains("\"ingested\":1"));
    let b = std::fs::read(t.0.join("b.ndjson")).unwrap();
    assert!(ok(&["ingest-ndjson", "t.tedge", "-"], Some(&b)).contains("\"ingested\":1"));
    let count = ok(&["query", "t.tedge", "SELECT COUNT(*) FROM spans"], None);
    assert!(count.contains('2'), "{count}");

    ok(&["export-ndjson", "t.tedge", "out.ndjson"], None);
    let exported = std::fs::read_to_string(t.0.join("out.ndjson")).unwrap();
    assert_eq!(exported.lines().count(), 2, "{exported}");
    ok(&["export-ndjson", "t.tedge"], None);
    for args in [
        &["export-ndjson", "t.tedge", "out2.ndjson", "extra"][..],
        &["stats", "t.tedge", "extra"],
        &["query", "t.tedge", "SELECT COUNT(*) FROM spans", "extra"],
        &["open", "--wal", "new.tedge", "extra"],
    ] {
        assert_refused(&edge(&t.0, args, None), "");
    }
    assert!(!t.0.join("out2.ndjson").exists());
    assert_no_database(&t.0, "new.tedge");
}
