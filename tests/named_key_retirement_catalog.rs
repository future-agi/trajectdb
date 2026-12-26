//! Named-key retirement lifecycle and public metadata, plus the ticket's two
//! repros run end to end with an encrypted table payload: A (pre-shred backup, SHRED,
//! restore, reopen with the same master key) and B (same `FROM SECRET` re-create after SHRED).
use std::{
    fs,
    path::{Path, PathBuf},
};
use trajectdb::crypto::aead::{CipherSuite, KeyRing};
use trajectdb::security::compliance::{
    evaluate_compliance_controls, run_power_on_crypto_self_tests, SecurityPostureSnapshot,
};
use trajectdb::{DbConfig, DbError, Span, SpanId, TraceId, TrajectDb};

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!("tdb-retire-{}", SpanId::new_random().to_hex())))
    }
    fn open(&self) -> TrajectDb {
        let mut config = DbConfig::new(self.0.join("db"));
        config.key_ring = Some(KeyRing::new(1, [0x14; 32]));
        TrajectDb::open(config).unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn assert_retired<T>(result: Result<T, DbError>) {
    match result {
        Err(DbError::InvalidArgument(message)) if message.contains("retired") => {}
        Err(error) => panic!("expected retired-name rejection, got {error}"),
        Ok(_) => panic!("catalog accepted a retired name"),
    }
}

#[test]
fn retired_name_is_reserved_before_and_after_restart() {
    let dir = Fixture::new();
    let db = dir.open();
    db.query("CREATE ENCRYPTION KEY 'policy'").unwrap();
    db.query("ROTATE ENCRYPTION KEY 'policy'").unwrap();
    db.query("SHRED ENCRYPTION KEY 'policy'").unwrap();
    let receipt = db.prove_erasure("policy").unwrap();
    assert_eq!(receipt.key_version, 2);
    assert_retired(db.query("CREATE ENCRYPTION KEY 'policy'"));
    assert_retired(db.query("CREATE ENCRYPTION KEY 'policy' FROM SECRET 'new-synthetic-input'"));
    assert_retired(db.query("ROTATE ENCRYPTION KEY 'policy'"));
    assert!(!db.shred_named_encryption_key("policy").unwrap());
    assert!(db.list_named_encryption_keys().unwrap().is_empty());
    db.query("CREATE ENCRYPTION KEY 'new_policy'").unwrap();
    drop(db);

    let reopened = dir.open();
    assert_retired(reopened.create_named_encryption_key(" policy ", [0x21; 32]));
    assert_retired(reopened.create_named_encryption_key_with_cipher(
        "policy",
        [0x22; 32],
        CipherSuite::Aes256Gcm,
    ));
    assert_retired(reopened.rotate_named_encryption_key("policy", [0x23; 32]));
    assert_retired(reopened.query("CREATE ENCRYPTION KEY 'policy'"));
    reopened
        .query("ROTATE ENCRYPTION KEY 'new_policy'")
        .unwrap();
    let keys = reopened.list_named_encryption_keys().unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].name, "new_policy");
    assert_eq!(keys[0].active_kid, 2);
    let repeated = reopened.prove_erasure("policy").unwrap();
    assert_eq!(repeated.audit_chain_tip, receipt.audit_chain_tip);
    assert_eq!(repeated.shredded_at_ns, receipt.shredded_at_ns);
    assert_eq!(repeated.key_version, receipt.key_version);
}

#[test]
fn retired_name_with_sql_secret_source() {
    let dir = Fixture::new();
    let db = dir.open();
    db.query("CREATE ENCRYPTION KEY 'label' FROM SECRET 'first-synthetic-input'")
        .unwrap();
    db.query("SHRED ENCRYPTION KEY 'label'").unwrap();
    drop(db);
    let db = dir.open();
    assert_retired(
        db.query("CREATE ENCRYPTION KEY 'label' FROM SECRET 'different-synthetic-input'"),
    );
    assert!(db.list_named_encryption_keys().unwrap().is_empty());
    assert_eq!(db.prove_erasure("label").unwrap().key_name, "label");
}

#[test]
fn pre_shred_backup_metadata_remains_outside_retirement_scope() {
    let dir = Fixture::new();
    let db = dir.open();
    db.query("CREATE ENCRYPTION KEY 'retention'").unwrap();
    let backup = dir.0.join("snapshot");
    db.backup_to(&backup).unwrap();
    let sealed = backup.join("kms/named_keys.tae2");
    let size = fs::metadata(&sealed).unwrap().len();
    assert!(size > 0);
    db.query("SHRED ENCRYPTION KEY 'retention'").unwrap();
    assert_eq!(fs::metadata(&sealed).unwrap().len(), size);
    assert!(dir.0.join("db/kms/shredded_keys.tae2").is_file());
    assert!(!backup.join("kms/shredded_keys.tae2").exists());
    assert!(db.list_named_encryption_keys().unwrap().is_empty());
}

#[test]
fn art17_reports_retention_limits() {
    let post = run_power_on_crypto_self_tests().unwrap();
    let mut posture = SecurityPostureSnapshot {
        tde_enabled: true,
        ..Default::default()
    };
    posture.active_key_versions.insert("sample".into(), 1);
    let controls = evaluate_compliance_controls(&post, &posture);
    let art = controls.iter().find(|c| c.control_id == "Art. 17").unwrap();
    assert_eq!(art.status, "partial");
    assert!(art.evidence.contains("pre-shred backups"));
    assert!(art.evidence.contains("FROM SECRET"));
    let off = evaluate_compliance_controls(&post, &SecurityPostureSnapshot::default());
    assert_eq!(
        off.iter()
            .find(|c| c.control_id == "Art. 17")
            .unwrap()
            .status,
        "advisory"
    );
}

// The initial metadata commit must succeed before removal from the vault.
// A directory at the destination simulates an unavailable metadata file.
#[test]
fn unwritable_retirement_metadata_leaves_catalog_intact() {
    let dir = Fixture::new();
    let db = dir.open();
    db.query("CREATE ENCRYPTION KEY 'pending'").unwrap();
    let metadata = dir.0.join("db/kms/shredded_keys.tae2");
    fs::create_dir(&metadata).unwrap();
    let result = db.query("SHRED ENCRYPTION KEY 'pending'");
    assert!(matches!(result, Err(DbError::Io(_))), "{result:?}");
    fs::remove_dir(&metadata).unwrap();
    let visible = db.list_named_encryption_keys().unwrap().len();
    drop(db);
    let reopened = dir.open();
    let persisted = reopened.list_named_encryption_keys().unwrap().len();
    println!("after failed reservation live={visible}, reopened={persisted}");
    assert_eq!((visible, persisted), (1, 1));
    reopened.query("SHRED ENCRYPTION KEY 'pending'").unwrap();
    let proof = reopened.prove_erasure("pending").unwrap();
    drop(reopened);
    let db = dir.open();
    assert_retired(db.query("CREATE ENCRYPTION KEY 'pending'"));
    assert_eq!(
        db.prove_erasure("pending").unwrap().audit_chain_tip,
        proof.audit_chain_tip
    );
}

#[test]
fn drop_alias_retains_name() {
    let dir = Fixture::new();
    let db = dir.open();
    db.query("CREATE ENCRYPTION KEY 'archived'").unwrap();
    db.query("DROP ENCRYPTION KEY 'archived'").unwrap();
    drop(db);
    let db = dir.open();
    assert_retired(db.query("CREATE ENCRYPTION KEY 'archived'"));
    assert_eq!(db.prove_erasure("archived").unwrap().key_name, "archived");
}

/// Same master key as `Fixture::open`, for a data directory produced by restore.
fn open_with_fixture_master(path: &Path) -> TrajectDb {
    let mut config = DbConfig::new(path);
    config.key_ring = Some(KeyRing::new(1, [0x14; 32]));
    TrajectDb::open(config).unwrap()
}

fn first_text(db: &TrajectDb, sql: &str) -> Option<String> {
    let result = db.query(sql).unwrap();
    result.rows.first()?.first()?.as_str().map(str::to_string)
}

fn assert_unreadable<T>(result: Result<T, DbError>) {
    match result {
        Err(DbError::PermissionDenied(_) | DbError::Corruption(_)) => {}
        Err(error) => panic!("expected PermissionDenied or Corruption, got {error}"),
        Ok(_) => panic!("a column sealed under a shredded key returned rows"),
    }
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// The documented outcome when a pre-shred backup still opens the key: no unqualified
/// "unrecoverable" claim in `src/`, and every claim site names the backup limit.
/// CHANGELOG.md history is not rewritten here.
fn assert_backup_caveat_published() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut dirs = vec![root.join("src")];
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                dirs.push(path);
            } else {
                let bytes = fs::read(&path).unwrap();
                assert!(
                    !contains_bytes(&bytes, b"permanently unrecoverable"),
                    "unqualified shred claim in {}",
                    path.display()
                );
            }
        }
    }
    for site in [
        "src/crypto/aead.rs",
        "docs/interfaces/http-rest-api.md",
        "docs/operations/backup-restore-pitr.md",
    ] {
        let text = fs::read_to_string(root.join(site)).unwrap().to_lowercase();
        assert!(text.contains("pre-shred backup"), "{site} lacks the pre-shred backup caveat");
    }
    let post = run_power_on_crypto_self_tests().unwrap();
    let mut posture = SecurityPostureSnapshot {
        tde_enabled: true,
        ..Default::default()
    };
    posture.active_key_versions.insert("sample".into(), 1);
    let controls = evaluate_compliance_controls(&post, &posture);
    let art = controls.iter().find(|c| c.control_id == "Art. 17").unwrap();
    assert_eq!(art.status, "partial");
    assert!(art.evidence.contains("pre-shred backups still hold the sealed key"));
}

/// Repro A from the ticket, pinned to the documented outcome: a plain restore of a backup taken
/// before SHRED brings the sealed key back, so the restored copy reads the canary. The backup
/// limit must be published at every claim site, and the documented remedy (SHRED again on the
/// restored copy) must seal the column. An error from the restored SELECT is a broken restore,
/// not an erasure, and fails this test.
#[test]
fn repro_a_pre_shred_backup_restored_with_same_master_key() {
    let dir = Fixture::new();
    let db = dir.open();
    db.query("CREATE ENCRYPTION KEY 'pii'").unwrap();
    db.query(
        "CREATE TABLE t (id Int64, s String ENCRYPTED WITH KEY 'pii') ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query("INSERT INTO t VALUES (1, 'CANARY')").unwrap();
    db.custom_tables().flush_table("t").unwrap();
    assert_eq!(first_text(&db, "SELECT s FROM t").as_deref(), Some("CANARY"));
    let backup = dir.0.join("bk1");
    db.backup_to(&backup).unwrap();
    db.query("SHRED ENCRYPTION KEY 'pii'").unwrap();
    assert_unreadable(db.query("SELECT s FROM t"));
    drop(db);

    let restored_dir = dir.0.join("restored");
    TrajectDb::restore_from_backup(&backup, &restored_dir).unwrap();
    let restored = open_with_fixture_master(&restored_dir);
    let result = restored
        .query("SELECT s FROM t")
        .unwrap_or_else(|error| panic!("restored copy of a pre-shred backup must read: {error}"));
    assert_eq!(result.rows.len(), 1, "restored copy returned other rows");
    let value = result.rows[0]
        .first()
        .and_then(|v| v.as_str())
        .map(str::to_string);
    assert_eq!(value.as_deref(), Some("CANARY"), "restored copy returned other rows");
    assert_backup_caveat_published();
    restored.query("SHRED ENCRYPTION KEY 'pii'").unwrap();
    assert_unreadable(restored.query("SELECT s FROM t"));
    assert_eq!(restored.prove_erasure("pii").unwrap().key_name, "pii");
}

/// Writes the repro A table under named key `pii`, takes a backup, then shreds `pii` and
/// retires the name `spare`, which had no key in the backup. Returns the backup path.
fn backup_then_shred(dir: &Fixture) -> PathBuf {
    let db = dir.open();
    db.query("CREATE ENCRYPTION KEY 'pii'").unwrap();
    db.query(
        "CREATE TABLE t (id Int64, s String ENCRYPTED WITH KEY 'pii') ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query("INSERT INTO t VALUES (1, 'CANARY')").unwrap();
    db.custom_tables().flush_table("t").unwrap();
    let backup = dir.0.join("bk-ledger");
    db.backup_to(&backup).unwrap();
    db.query("SHRED ENCRYPTION KEY 'pii'").unwrap();
    db.query("CREATE ENCRYPTION KEY 'spare'").unwrap();
    db.query("SHRED ENCRYPTION KEY 'spare'").unwrap();
    drop(db);
    backup
}

/// Restore with the live catalog's erasure ledger re-applies the shred before the restored
/// copy serves a query: the column sealed under `pii` stays unreadable, both names stay
/// retired after reopen, and `PROVE ERASURE` on the restored copy issues a receipt.
#[test]
fn restore_with_erasure_ledger_reapplies_shred() {
    let dir = Fixture::new();
    let backup = backup_then_shred(&dir);

    let restored_dir = dir.0.join("restored-ledger");
    let mut config = DbConfig::new(&restored_dir);
    config.key_ring = Some(KeyRing::new(1, [0x14; 32]));
    let report =
        TrajectDb::restore_from_backup_with_erasure_ledger(&backup, dir.0.join("db"), config)
            .unwrap();
    assert_eq!(report.erasures_reapplied, 1);
    assert_eq!(report.names_reserved, 1);
    assert!(report.restore.files_copied > 0);

    let restored = open_with_fixture_master(&restored_dir);
    assert_unreadable(restored.query("SELECT s FROM t"));
    assert!(restored.list_named_encryption_keys().unwrap().is_empty());
    assert_retired(restored.query("CREATE ENCRYPTION KEY 'pii'"));
    assert_retired(restored.query("CREATE ENCRYPTION KEY 'spare'"));
    assert_eq!(restored.prove_erasure("pii").unwrap().key_name, "pii");
    drop(restored);

    let reopened = open_with_fixture_master(&restored_dir);
    assert_unreadable(reopened.query("SELECT s FROM t"));
    assert_retired(reopened.query("CREATE ENCRYPTION KEY 'pii'"));
}

/// A ledger that fails authentication refuses the restore before the target is written, and
/// a directory with neither a ledger nor WAL segment files is refused instead of re-applying
/// nothing.
#[test]
fn restore_with_tampered_or_missing_erasure_ledger_is_refused() {
    let dir = Fixture::new();
    let backup = backup_then_shred(&dir);

    let ledger_dir = dir.0.join("ledger-copy");
    fs::create_dir_all(ledger_dir.join("kms")).unwrap();
    let mut sealed = fs::read(dir.0.join("db/kms/shredded_keys.tae2")).unwrap();
    let last = sealed.len() - 1;
    sealed[last] ^= 0x01;
    fs::write(ledger_dir.join("kms/shredded_keys.tae2"), &sealed).unwrap();

    let restored_dir = dir.0.join("restored-tampered");
    let mut config = DbConfig::new(&restored_dir);
    config.key_ring = Some(KeyRing::new(1, [0x14; 32]));
    assert!(
        TrajectDb::restore_from_backup_with_erasure_ledger(&backup, &ledger_dir, config).is_err(),
        "a tampered erasure ledger must refuse the restore"
    );
    assert!(!restored_dir.exists(), "a refused restore must not write the target");

    let empty_dir = dir.0.join("no-ledger");
    fs::create_dir_all(&empty_dir).unwrap();
    let mut config = DbConfig::new(&restored_dir);
    config.key_ring = Some(KeyRing::new(1, [0x14; 32]));
    assert!(matches!(
        TrajectDb::restore_from_backup_with_erasure_ledger(&backup, &empty_dir, config),
        Err(DbError::InvalidArgument(_))
    ));
    assert!(!restored_dir.exists());
}

fn fixture_master_config(path: &Path) -> DbConfig {
    let mut config = DbConfig::new(path);
    config.key_ring = Some(KeyRing::new(1, [0x14; 32]));
    config
}

/// The ledger directory must not be the restore target, contain it or sit inside it: the
/// restore would replace the only current ledger with the backup's older copy. The call
/// refuses before writing, and the live ledger and its shred stay as they were.
#[test]
fn restore_with_erasure_ledger_refuses_ledger_overlapping_target() {
    let dir = Fixture::new();
    let backup = backup_then_shred(&dir);
    let live = dir.0.join("db");
    let ledger_before = fs::read(live.join("kms/shredded_keys.tae2")).unwrap();
    let inside_ledger = live.join("nested-restore");
    for target in [live.clone(), dir.0.clone(), inside_ledger.clone()] {
        let result = TrajectDb::restore_from_backup_with_erasure_ledger(
            &backup,
            &live,
            fixture_master_config(&target),
        );
        assert!(
            matches!(&result, Err(DbError::InvalidArgument(m)) if m.contains("erasure ledger directory")),
            "target {} overlapping the ledger must be refused, got {result:?}",
            target.display()
        );
    }
    assert!(!inside_ledger.exists());
    assert_eq!(fs::read(live.join("kms/shredded_keys.tae2")).unwrap(), ledger_before);
    let db = dir.open();
    assert_unreadable(db.query("SELECT s FROM t"));
    assert_retired(db.query("CREATE ENCRYPTION KEY 'pii'"));
}

/// Inputs that cannot authenticate the ledger or durably re-apply it are refused with
/// `InvalidArgument` before the target is written: no master key, a read-only configuration,
/// and a ledger directory that holds only a plaintext `kms/shredded_keys.json`.
#[test]
fn restore_with_erasure_ledger_refuses_unsafe_inputs_before_writing() {
    let dir = Fixture::new();
    let backup = backup_then_shred(&dir);
    let live = dir.0.join("db");
    let target = dir.0.join("restored-refused");

    let no_master = DbConfig::new(&target);
    let mut read_only = fixture_master_config(&target);
    read_only.read_only = true;
    for (case, config) in [("no master key", no_master), ("read-only", read_only)] {
        let result = TrajectDb::restore_from_backup_with_erasure_ledger(&backup, &live, config);
        assert!(
            matches!(result, Err(DbError::InvalidArgument(_))),
            "{case}: expected InvalidArgument, got {result:?}"
        );
        assert!(!target.exists(), "{case}: a refused restore must not write the target");
    }

    let plaintext_ledger = dir.0.join("plaintext-ledger");
    fs::create_dir_all(plaintext_ledger.join("kms")).unwrap();
    fs::write(
        plaintext_ledger.join("kms/shredded_keys.json"),
        r#"{"records":[],"version":1}"#,
    )
    .unwrap();
    for config in [DbConfig::new(&target), fixture_master_config(&target)] {
        let result =
            TrajectDb::restore_from_backup_with_erasure_ledger(&backup, &plaintext_ledger, config);
        assert!(
            matches!(result, Err(DbError::InvalidArgument(_))),
            "a plaintext ledger must be refused, got {result:?}"
        );
        assert!(!target.exists());
    }
}

fn user_span(user: &str, trace_id: TraceId) -> Span {
    Span {
        trace_id,
        span_id: SpanId::new_random(),
        name: format!("{user}-span"),
        user_id: user.into(),
        ..Default::default()
    }
}

fn user_span_count(db: &TrajectDb, user: &str) -> i64 {
    db.query(&format!("SELECT COUNT(*) FROM spans WHERE user_id = '{user}'"))
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap()
}

/// `DELETE USER` and `PURGE TRACE` run on the live node after the backup are re-applied from the
/// ledger directory's WAL before the restored copy serves a query, also after reopen. A
/// `DELETE USER` that the backup already holds is not run again, so the spans that user wrote
/// after it survive. A plain restore of the same backup still returns the erased rows (control).
#[test]
fn restore_with_erasure_ledger_reapplies_later_delete_user_and_purge_trace() {
    let dir = Fixture::new();
    let backup = dir.0.join("bk-wal-erasures");
    let purged = TraceId::new_random();
    {
        let db = dir.open();
        // The sealed ledger file exists once a name has been retired.
        db.query("CREATE ENCRYPTION KEY 'spare'").unwrap();
        db.query("SHRED ENCRYPTION KEY 'spare'").unwrap();
        db.ingest_spans(vec![user_span("returning", TraceId::new_random())])
            .unwrap();
        db.delete_user_data("returning").unwrap();
        db.ingest_spans(vec![
            user_span("returning", TraceId::new_random()),
            user_span("alice", TraceId::new_random()),
            user_span("bob", TraceId::new_random()),
            user_span("carol", purged),
        ])
        .unwrap();
        assert_eq!(user_span_count(&db, "returning"), 1);
        db.backup_to(&backup).unwrap();
        db.delete_user_data("alice").unwrap();
        db.purge_trace(&purged).unwrap();
        assert_eq!(user_span_count(&db, "alice"), 0);
        assert_eq!(user_span_count(&db, "carol"), 0);
    }

    let restored_dir = dir.0.join("restored-wal-erasures");
    let report = TrajectDb::restore_from_backup_with_erasure_ledger(
        &backup,
        dir.0.join("db"),
        fixture_master_config(&restored_dir),
    )
    .unwrap();
    assert!(report.erasure_history_checked);
    assert_eq!(report.user_erasures_reapplied, 1);
    assert_eq!(report.trace_purges_reapplied, 1);
    assert_eq!((report.erasures_reapplied, report.names_reserved), (0, 0));
    let restored = open_with_fixture_master(&restored_dir);
    assert_eq!(user_span_count(&restored, "alice"), 0);
    assert_eq!(user_span_count(&restored, "carol"), 0);
    assert_eq!(user_span_count(&restored, "bob"), 1);
    assert_eq!(user_span_count(&restored, "returning"), 1);
    drop(restored);
    let reopened = open_with_fixture_master(&restored_dir);
    assert_eq!(user_span_count(&reopened, "alice"), 0);
    assert_eq!(user_span_count(&reopened, "carol"), 0);
    assert_eq!(user_span_count(&reopened, "returning"), 1);
    drop(reopened);

    let plain_dir = dir.0.join("restored-plain");
    TrajectDb::restore_from_backup(&backup, &plain_dir).unwrap();
    let plain = open_with_fixture_master(&plain_dir);
    assert_eq!(user_span_count(&plain, "alice"), 1);
    assert_eq!(user_span_count(&plain, "carol"), 1);
}

/// A ledger directory holding only `kms/shredded_keys.tae2` has no WAL: the named-key shred is
/// re-applied, the report says the erasure history was not checked, and a later `DELETE USER`
/// is not known to the restore.
#[test]
fn restore_with_kms_only_erasure_ledger_reports_unchecked_history() {
    let dir = Fixture::new();
    let backup = dir.0.join("bk-kms-only");
    {
        let db = dir.open();
        db.query("CREATE ENCRYPTION KEY 'pii'").unwrap();
        db.ingest_spans(vec![user_span("alice", TraceId::new_random())])
            .unwrap();
        db.backup_to(&backup).unwrap();
        db.query("SHRED ENCRYPTION KEY 'pii'").unwrap();
        db.delete_user_data("alice").unwrap();
    }
    let kms_only = dir.0.join("kms-only-ledger");
    fs::create_dir_all(kms_only.join("kms")).unwrap();
    fs::copy(
        dir.0.join("db/kms/shredded_keys.tae2"),
        kms_only.join("kms/shredded_keys.tae2"),
    )
    .unwrap();

    let restored_dir = dir.0.join("restored-kms-only");
    let report = TrajectDb::restore_from_backup_with_erasure_ledger(
        &backup,
        &kms_only,
        fixture_master_config(&restored_dir),
    )
    .unwrap();
    assert!(!report.erasure_history_checked);
    assert_eq!(report.erasures_reapplied, 1);
    assert_eq!(
        (report.user_erasures_reapplied, report.trace_purges_reapplied),
        (0, 0)
    );
    let restored = open_with_fixture_master(&restored_dir);
    assert!(restored.list_named_encryption_keys().unwrap().is_empty());
    assert_retired(restored.query("CREATE ENCRYPTION KEY 'pii'"));
    assert_eq!(user_span_count(&restored, "alice"), 1);
}

/// A ledger directory from another database under the same master key is refused before the
/// target is written, so its erasures are not applied to an unrelated copy: one whose WAL
/// reaches past the backup with different records, and one whose WAL ends before the backup's
/// last WAL record.
#[test]
fn restore_with_erasure_ledger_from_another_database_is_refused() {
    let dir = Fixture::new();
    let longer = Fixture::new();
    let shorter = Fixture::new();
    let backup = dir.0.join("bk-other-ledger");
    {
        let db = dir.open();
        for _ in 0..8 {
            db.ingest_spans(vec![user_span("alice", TraceId::new_random())])
                .unwrap();
        }
        db.backup_to(&backup).unwrap();
    }
    {
        let db = longer.open();
        db.query("CREATE ENCRYPTION KEY 'spare'").unwrap();
        db.query("SHRED ENCRYPTION KEY 'spare'").unwrap();
        for _ in 0..32 {
            db.ingest_spans(vec![user_span("mallory", TraceId::new_random())])
                .unwrap();
        }
        db.delete_user_data("alice").unwrap();
    }
    {
        let db = shorter.open();
        db.query("CREATE ENCRYPTION KEY 'spare'").unwrap();
        db.query("SHRED ENCRYPTION KEY 'spare'").unwrap();
    }
    for (case, other) in [("longer WAL", &longer), ("shorter WAL", &shorter)] {
        let restored_dir = dir.0.join("restored-other-ledger");
        let result = TrajectDb::restore_from_backup_with_erasure_ledger(
            &backup,
            other.0.join("db"),
            fixture_master_config(&restored_dir),
        );
        assert!(
            matches!(&result, Err(DbError::InvalidArgument(m)) if m.contains("does not match the backup")),
            "{case}: a ledger from another database must be refused, got {result:?}"
        );
        assert!(!restored_dir.exists(), "{case}: a refused restore must not write the target");
    }
}

/// A ledger directory whose WAL lacks a record after the backup's LSN (here the segment that
/// held the first record after the backup was removed, as archive pruning would) is refused
/// before the target is written, because a `DELETE USER` in the missing range could not be
/// re-applied.
#[test]
fn restore_with_erasure_ledger_refuses_wal_gap_after_backup() {
    use trajectdb::storage::wal::{list_wal_segments, scan_segment_max_lsn};
    let dir = Fixture::new();
    let backup = dir.0.join("bk-gap");
    let backup_lsn;
    {
        let db = dir.open();
        db.query("CREATE ENCRYPTION KEY 'spare'").unwrap();
        db.query("SHRED ENCRYPTION KEY 'spare'").unwrap();
        db.ingest_spans(vec![user_span("alice", TraceId::new_random())])
            .unwrap();
        db.backup_to(&backup).unwrap();
        backup_lsn = db.wal_last_lsn();
        db.ingest_spans(vec![user_span("bob", TraceId::new_random())])
            .unwrap();
        db.flush().unwrap();
        db.delete_user_data("alice").unwrap();
        db.flush().unwrap();
    }
    let live = dir.0.join("db");
    let ledger = dir.0.join("ledger-with-gap");
    let mut copied = Vec::new();
    for sub in ["kms", "wal", "wal_archive"] {
        let from = live.join(sub);
        if !from.exists() {
            continue;
        }
        fs::create_dir_all(ledger.join(sub)).unwrap();
        for entry in fs::read_dir(&from).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_file() {
                fs::copy(entry.path(), ledger.join(sub).join(entry.file_name())).unwrap();
            }
        }
        if sub != "kms" {
            copied.extend(
                list_wal_segments(&ledger.join(sub))
                    .unwrap()
                    .into_iter()
                    .map(|(_, path)| path),
            );
        }
    }
    let holder = copied
        .iter()
        .filter(|path| scan_segment_max_lsn(path) > backup_lsn)
        .min_by_key(|path| scan_segment_max_lsn(path))
        .expect("a WAL segment holds the first record after the backup")
        .clone();
    for path in &copied {
        if path.file_name() == holder.file_name() {
            fs::remove_file(path).unwrap();
        }
    }
    let restored_dir = dir.0.join("restored-gap");
    let result = TrajectDb::restore_from_backup_with_erasure_ledger(
        &backup,
        &ledger,
        fixture_master_config(&restored_dir),
    );
    assert!(
        matches!(&result, Err(DbError::InvalidArgument(m)) if m.contains("has no record at LSN")),
        "a ledger WAL with a gap after the backup must be refused, got {result:?}"
    );
    assert!(!restored_dir.exists());
}

/// A database that never retired a named key has no `kms/shredded_keys.tae2`. Its WAL still
/// records the later erasures, so the restore re-applies a `DELETE USER` run after the backup
/// and reports no named-key shred.
#[test]
fn restore_with_erasure_ledger_without_named_keys_reapplies_later_delete_user() {
    let dir = Fixture::new();
    let backup = dir.0.join("bk-no-named-keys");
    {
        let db = dir.open();
        db.ingest_spans(vec![
            user_span("alice", TraceId::new_random()),
            user_span("bob", TraceId::new_random()),
        ])
        .unwrap();
        db.backup_to(&backup).unwrap();
        db.delete_user_data("alice").unwrap();
    }
    let live = dir.0.join("db");
    assert!(!live.join("kms/shredded_keys.tae2").exists());
    let restored_dir = dir.0.join("restored-no-named-keys");
    let report = TrajectDb::restore_from_backup_with_erasure_ledger(
        &backup,
        &live,
        fixture_master_config(&restored_dir),
    )
    .unwrap();
    assert!(report.erasure_history_checked);
    assert_eq!(report.user_erasures_reapplied, 1);
    assert_eq!((report.erasures_reapplied, report.names_reserved), (0, 0));
    let restored = open_with_fixture_master(&restored_dir);
    assert_eq!(user_span_count(&restored, "alice"), 0);
    assert_eq!(user_span_count(&restored, "bob"), 1);
}

/// A database upgraded to at-rest encryption keeps in `wal_archive/` the plaintext segments it
/// archived before the upgrade. Here they are among the backup's last WAL LSNs: the restore
/// compares them with the ledger directory's copies and still re-applies the encrypted
/// `DELETE USER` run after the backup.
#[test]
fn restore_with_erasure_ledger_reads_wal_archived_before_encryption() {
    use trajectdb::storage::wal::{list_wal_segments, read_wal_segment_entries};
    let dir = Fixture::new();
    let live = dir.0.join("db");
    let backup = dir.0.join("bk-pre-encryption");
    {
        let db = TrajectDb::open(DbConfig::new(&live)).unwrap();
        db.ingest_spans(vec![
            user_span("alice", TraceId::new_random()),
            user_span("bob", TraceId::new_random()),
        ])
        .unwrap();
        db.flush().unwrap();
        db.rotate_encryption_key(1, [0x14; 32]).unwrap();
        db.backup_to(&backup).unwrap();
        db.delete_user_data("alice").unwrap();
    }
    assert!(
        list_wal_segments(&backup.join("wal_archive"))
            .unwrap()
            .iter()
            .any(|(_, path)| read_wal_segment_entries(path).is_ok_and(|e| !e.is_empty())),
        "the backup's wal_archive/ must hold a plaintext segment from before the upgrade"
    );
    let restored_dir = dir.0.join("restored-pre-encryption");
    let report = TrajectDb::restore_from_backup_with_erasure_ledger(
        &backup,
        &live,
        fixture_master_config(&restored_dir),
    )
    .unwrap();
    assert!(report.erasure_history_checked);
    assert_eq!(report.user_erasures_reapplied, 1);
    let restored = open_with_fixture_master(&restored_dir);
    assert_eq!(user_span_count(&restored, "alice"), 0);
    assert_eq!(user_span_count(&restored, "bob"), 1);
}

/// Repro B from the ticket: the same name and the same `FROM SECRET` passphrase after SHRED
/// must not bring the flushed column back, and the shred record must survive, also after reopen.
#[test]
fn repro_b_same_from_secret_recreate_keeps_column_sealed() {
    let dir = Fixture::new();
    let db = dir.open();
    db.query("CREATE ENCRYPTION KEY 'k1' FROM SECRET 'hunter2'").unwrap();
    db.query(
        "CREATE TABLE t2 (id Int64, ssn String ENCRYPTED WITH KEY 'k1') ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query("INSERT INTO t2 VALUES (1, '123-45-6789')").unwrap();
    db.custom_tables().flush_table("t2").unwrap();
    assert_eq!(first_text(&db, "SELECT ssn FROM t2").as_deref(), Some("123-45-6789"));
    db.query("SHRED ENCRYPTION KEY 'k1'").unwrap();
    let receipt = db.prove_erasure("k1").unwrap();

    let recreate = db.query("CREATE ENCRYPTION KEY 'k1' FROM SECRET 'hunter2'");
    let refused = matches!(&recreate, Err(DbError::InvalidArgument(m)) if m.contains("retired"));
    match &recreate {
        Ok(_) => {}
        Err(error) => assert!(refused, "unexpected re-create error: {error}"),
    }
    assert_unreadable(db.query("SELECT ssn FROM t2"));
    let repeated = db.prove_erasure("k1").unwrap();
    assert_eq!(repeated.audit_chain_tip, receipt.audit_chain_tip);
    assert_eq!(repeated.shredded_at_ns, receipt.shredded_at_ns);
    drop(db);

    let db = dir.open();
    assert_unreadable(db.query("SELECT ssn FROM t2"));
    if refused {
        assert_retired(db.query("CREATE ENCRYPTION KEY 'k1' FROM SECRET 'hunter2'"));
        assert_unreadable(db.query("SELECT ssn FROM t2"));
    }
    let reopened = db.prove_erasure("k1").unwrap();
    assert_eq!(reopened.audit_chain_tip, receipt.audit_chain_tip);
    assert_eq!(reopened.shredded_at_ns, receipt.shredded_at_ns);
    assert_eq!(reopened.key_version, receipt.key_version);
}
