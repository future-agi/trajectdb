//! Ordinary crash windows using a synthetic child that exits before Drop.
use std::fs;
use std::path::PathBuf;
use trajectdb::security::AuditLogger;
use trajectdb::SpanId;

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let path =
            std::env::temp_dir().join(format!("audit-window-{}", SpanId::new_random().to_hex()));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
    fn ledger(&self) -> PathBuf {
        self.0.join("events.jsonl")
    }
    fn anchor(&self) -> PathBuf {
        self.0.join(".events_anchor.json")
    }
    fn open(&self) -> AuditLogger {
        AuditLogger::open(self.ledger(), true).unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn buffered_records_roll_forward_instead_of_advancing_ahead_of_data() {
    const CHILD: &str = "AUDIT_FIXTURE_CHILD_PATH";
    if let Some(path) = std::env::var_os(CHILD) {
        let live = AuditLogger::open(path, true).unwrap();
        if std::env::var_os("AUDIT_HAS_PREFIX").is_some() {
            live.log_event("fixture", "reader", "demo", "setup", "fixture", "ok")
                .unwrap();
        }
        live.log_event_buffered(
            "fixture",
            "reader",
            "demo",
            "sql.query",
            "SELECT 1",
            "allow",
        )
        .unwrap();
        assert!(live.verify_chain().unwrap().valid);
        std::process::exit(0);
    }
    for count in [0, 1] {
        let root = Fixture::new();
        let mut child = std::process::Command::new(std::env::current_exe().unwrap());
        let exact = match module_path!().split_once("::") {
            Some((_, mod_path)) => {
                format!("{mod_path}::buffered_records_roll_forward_instead_of_advancing_ahead_of_data")
            }
            None => "buffered_records_roll_forward_instead_of_advancing_ahead_of_data".to_string(),
        };
        child
            .args(["--exact", &exact])
            .env_clear()
            .env(CHILD, root.ledger());
        if count == 1 {
            child.env("AUDIT_HAS_PREFIX", "1");
        }
        assert!(child.status().unwrap().success());
        let checkpoint = fs::read_to_string(root.anchor()).unwrap();
        let saved = trajectdb::codec::json::parse(&checkpoint).unwrap();
        assert_eq!(saved.get("total_entries").unwrap().as_u64(), Some(count));
        let resumed = root.open();
        let report = resumed.verify_chain().unwrap();
        assert!(report.valid);
        assert_eq!(report.total_entries, count + 1);
        let next = resumed
            .log_event(
                "fixture",
                "reader",
                "demo",
                "sql.query",
                "SELECT 2",
                "allow",
            )
            .unwrap();
        assert_eq!(next.seq, count + 2);
        assert_eq!(next.prev_hash, report.head_hash);
        drop(resumed);
        assert!(root.open().verify_chain().unwrap().valid);
    }
}

#[test]
fn interrupted_line_is_archived_after_the_complete_prefix() {
    use std::io::Write;
    let root = Fixture::new();
    let live = root.open();
    let entry = live
        .log_event("fixture", "reader", "demo", "setup", "fixture", "ok")
        .unwrap();
    drop(live);
    let mut file = fs::OpenOptions::new()
        .append(true)
        .open(root.ledger())
        .unwrap();
    let partial = b"{\"action\":\"sql.";
    file.write_all(partial).unwrap();
    file.sync_data().unwrap();
    drop(file);
    let restored = root.open();
    let report = restored.verify_chain().unwrap();
    assert!(report.valid);
    assert_eq!(report.total_entries, 1);
    assert_eq!(report.head_hash, entry.entry_hash);
    let archived = fs::read_dir(&root.0)
        .unwrap()
        .flatten()
        .find(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("events.jsonl.partial.")
        })
        .unwrap();
    assert_eq!(fs::read(archived.path()).unwrap(), partial);
    assert_eq!(
        restored
            .log_event("fixture", "reader", "demo", "setup", "fixture", "ok")
            .unwrap()
            .seq,
        2
    );
}
