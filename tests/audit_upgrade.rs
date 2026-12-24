//! Offline operator upgrade, using the pre-checkpoint JSONL format only.
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use trajectdb::security::{AuditEvent, AuditLogger, AUDIT_GENESIS_HASH};
use trajectdb::{DbConfig, SpanId, TrajectDb};

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let root =
            std::env::temp_dir().join(format!("audit-upgrade-{}", SpanId::new_random().to_hex()));
        fs::create_dir_all(root.join("audit")).unwrap();
        Self(root)
    }

    fn old(&self) -> PathBuf {
        self.0.join("audit/old.jsonl")
    }
    fn new_file(&self) -> PathBuf {
        self.0.join("audit/current.jsonl")
    }

    fn fixture(&self) -> Vec<AuditEvent> {
        let mut events = Vec::new();
        let mut prev = AUDIT_GENESIS_HASH.to_owned();
        let mut bytes = String::new();
        for seq in 1..=3 {
            let mut event = AuditEvent {
                seq,
                ts_ns: 1_700_000_000_000_000_000 + seq,
                actor: "fixture".into(),
                role: "reader".into(),
                tenant: "demo".into(),
                action: "sql.query".into(),
                resource: format!("SELECT {seq}"),
                outcome: "allow".into(),
                prev_hash: prev,
                entry_hash: String::new(),
            };
            event.entry_hash = event.compute_expected_hash();
            prev = event.entry_hash.clone();
            bytes.push_str(&event.to_json().to_canonical_string());
            bytes.push('\n');
            events.push(event);
        }
        fs::write(self.old(), bytes).unwrap();
        events
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn upgrade_preserves_archived_history_and_prior_tips() {
    let tmp = Scratch::new();
    let events = tmp.fixture();
    let old_bytes = fs::read(tmp.old()).unwrap();
    let completed = Command::new(env!("CARGO_BIN_EXE_trajectdb"))
        .arg("audit-upgrade")
        .arg("--legacy")
        .arg(tmp.old())
        .arg("--output")
        .arg(tmp.new_file())
        .args([
            "--expected-count",
            "3",
            "--expected-head",
            &events[2].entry_hash,
        ])
        .output()
        .unwrap();
    assert!(
        completed.status.success(),
        "{}",
        String::from_utf8_lossy(&completed.stderr)
    );
    assert_eq!(fs::read(tmp.old()).unwrap(), old_bytes);
    let mut cfg = DbConfig::new(&tmp.0);
    cfg.audit_log_path = Some(tmp.new_file());
    {
        let db = TrajectDb::open(cfg.clone()).unwrap();
        let rows = db.audit_logger().query_logs(10, None).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].action, "audit.legacy_sealed");
        assert!(rows[0].resource.contains(&events[2].entry_hash));
        assert!(
            db.audit_logger()
                .contains_verified_tip(&events[0].entry_hash)
                .unwrap()
        );
        db.query("CREATE TABLE upgraded (n Int64) ENGINE = MergeTree ORDER BY n")
            .unwrap();
    }
    let db = TrajectDb::open(cfg).unwrap();
    assert!(db.audit_logger().verify_chain().unwrap().valid);
    assert!(
        db.audit_logger()
            .contains_verified_tip(&events[1].entry_hash)
            .unwrap()
    );
    // a compliance-bundle tip recorded before the upgrade must be the archived entry at
    // its recorded count, not merely present somewhere in the archive.
    assert!(
        db.audit_logger()
            .contains_verified_tip_at(&events[1].entry_hash, 2)
            .unwrap()
    );
    assert!(
        !db.audit_logger()
            .contains_verified_tip_at(&events[1].entry_hash, 3)
            .unwrap()
    );
    assert_eq!(fs::read(tmp.old()).unwrap(), old_bytes);
}

#[test]
fn legacy_without_operator_cutover_is_read_only() {
    let tmp = Scratch::new();
    tmp.fixture();
    let original = fs::read(tmp.old()).unwrap();
    let reader = AuditLogger::open(tmp.old(), false).unwrap();
    assert!(!reader.verify_chain().unwrap().valid);
    assert_eq!(reader.query_logs(10, None).unwrap().len(), 3);
    let error = reader
        .log_event_buffered(
            "fixture",
            "reader",
            "demo",
            "sql.query",
            "SELECT 4",
            "allow",
        )
        .unwrap_err();
    assert!(error.to_string().contains("checkpoint"));
    assert_eq!(fs::read(tmp.old()).unwrap(), original);
}
