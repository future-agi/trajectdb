//! Exercise the actual CLI in a private working directory, including help and error paths.
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use trajectdb::{Span, SpanId, TraceId, TrajectDb};

struct Sandbox(PathBuf);
impl Sandbox {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("tra213-{}", SpanId::new_random().to_hex()));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
    fn cli(&self, args: &[&str], data: Option<&str>) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_trajectdb"));
        cmd.current_dir(&self.0)
            .args(args)
            .env_remove("TRAJECTDB_DATA_DIR")
            .env_remove("TRAJECTDB_URL");
        if let Some(dir) = data {
            cmd.env("TRAJECTDB_DATA_DIR", dir);
        }
        cmd.output().unwrap()
    }
}
impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn help_and_invalid_flags_never_open_a_database() {
    let root = Sandbox::new();
    for command in ["demo", "bench"] {
        for flag in ["-h", "--help"] {
            let result = root.cli(&[command, flag], None);
            assert!(result.status.success());
            let text = String::from_utf8(result.stdout).unwrap();
            assert!(
                text.contains(&format!("trajectdb {command}"))
                    && !text.contains("Benchmark Report")
            );
        }
    }
    for args in [
        &["demo", "--bogus"][..],
        &["demo", "--data"],
        &["demo", "--data="],
        &["demo", "--data", "--bogus"],
        &["demo", "stray"],
        &["bench", "--turns=0"],
        &["bench", "--traces=no"],
    ] {
        let result = root.cli(args, Some("env"));
        assert_eq!(result.status.code(), Some(1), "{args:?}");
    }
    assert_eq!(fs::read_dir(&root.0).unwrap().count(), 0);
}

#[test]
fn data_flag_wins_and_only_explicit_targets_are_seeded() {
    let root = Sandbox::new();
    for (dir, args) in [
        ("samples", &["demo", "--data=samples"][..]),
        ("other", &["demo", "--data", "other"]),
        ("alias", &["demo", "--data-dir=alias"]),
    ] {
        let out = root.cli(args, Some("env"));
        assert!(out.status.success(), "{out:?}");
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert!(stdout.contains("14)"), "demo reports missing");
        assert!(root.0.join(dir).exists(), "{args:?}");
        assert!(!root.0.join("env").exists());
        assert!(!root.0.join("trajectdb_data").exists());
        let stats = TrajectDb::open_path(root.0.join(dir))
            .unwrap()
            .stats()
            .unwrap();
        assert_eq!((stats.total_spans, stats.total_traces), (600, 40));
    }
}

#[test]
fn stopped_database_is_preserved_by_default() {
    let root = Sandbox::new();
    let data = root.0.join("trajectdb_data");
    let db = TrajectDb::open_path(&data).unwrap();
    db.ingest_spans(vec![Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        ..Default::default()
    }])
    .unwrap();
    drop(db);
    assert_eq!(root.cli(&["demo"], None).status.code(), Some(1));
    assert_eq!(
        TrajectDb::open_path(&data)
            .unwrap()
            .stats()
            .unwrap()
            .total_spans,
        1
    );
    let added = root.cli(&["demo", "--allow-existing"], None);
    assert!(added.status.success(), "{added:?}");
    assert_eq!(
        TrajectDb::open_path(&data)
            .unwrap()
            .stats()
            .unwrap()
            .total_spans,
        601
    );
}

#[test]
fn bench_accepts_equals_form() {
    let root = Sandbox::new();
    let out = root.cli(&["bench", "--traces=2", "--turns=3"], None);
    assert!(out.status.success(), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stdout).contains("2 traces x 3 turns = 6 spans"));
}
