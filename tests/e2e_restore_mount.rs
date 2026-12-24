use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use trajectdb::codec::json;
use trajectdb::storage::backup::{DATA_DIR_LOCK_FILE, DataDirLock, create_backup, restore_backup};
use trajectdb::{SpanId, TrajectDb};

/// Restores the parent's write bit even when an assertion fails, so the
/// temporary tree can always be removed.
struct WritableOnDrop<'a>(&'a Path);

impl Drop for WritableOnDrop<'_> {
    fn drop(&mut self) {
        let _ = fs::set_permissions(self.0, fs::Permissions::from_mode(0o755));
    }
}

fn files_under(root: &Path, dir: &Path, out: &mut BTreeSet<String>) -> std::io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            files_under(root, &path, out)?;
        } else {
            let rel = path.strip_prefix(root).expect("entry below root");
            out.insert(rel.to_string_lossy().replace('\\', "/"));
        }
    }
    Ok(())
}

#[test]
fn restore_writes_only_inside_the_target_and_preserves_its_inode() -> trajectdb::Result<()> {
    let dir = std::env::temp_dir().join(format!("tra244-{}", SpanId::new_random().to_hex()));
    let src = dir.join("db");
    let backup = dir.join("backup");
    let parent = dir.join("parent");
    let target = parent.join("mount");
    fs::create_dir_all(src.join("segments"))?;
    fs::write(src.join("segments/a"), "good")?;
    fs::write(src.join("MANIFEST"), "flushed_lsn=7\n")?;
    fs::create_dir_all(target.join("wal"))?;
    fs::write(target.join("wal/000001.wal"), "old wal")?;
    fs::write(target.join("stale"), "old")?;
    create_backup(&src, &backup)?;
    let inode = fs::metadata(&target)?.ino();
    let lock = DataDirLock::acquire_existing_dir(&target)?;
    assert!(restore_backup(&backup, &target).is_err());
    drop(lock);

    let guard = WritableOnDrop(&parent);
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o555))?;
    // uid 0 (or CAP_DAC_OVERRIDE) ignores the read-only parent, so the check
    // below would pass without proving anything. Skip instead of passing vacuously.
    let probe = parent.join(".tra244-root-probe");
    if fs::File::create(&probe).is_ok() {
        let _ = fs::remove_file(&probe);
        drop(guard);
        fs::remove_dir_all(&dir)?;
        // Panics under TDB_STRICT_SKIPS=1; otherwise prints one skip line.
        crate::require::require_or_skip(
            crate::require::Capability::NonRoot,
            "restore_writes_only_inside_the_target_and_preserves_its_inode did not run: \
             running as root (a 0555 parent does not block writes)",
        );
        return Ok(());
    }
    let restored = TrajectDb::restore_from_backup(&backup, &target);
    drop(guard);
    restored?;

    assert_eq!(fs::metadata(&target)?.ino(), inode);
    assert!(!target.join("stale").exists());
    assert!(!target.join("wal").exists());
    assert_eq!(fs::read_dir(&parent)?.count(), 1);
    assert!(!fs::read_dir(&parent)?.any(|e| {
        e.unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".trajectdb_restore")
    }));
    assert!(!fs::read_dir(&target)?.any(|e| {
        e.unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".trajectdb_restore")
    }));

    // The target holds exactly the manifest file set (plus the data-directory
    // lock the restore held), with bytes equal to the verified backup copy.
    let manifest = json::parse(&fs::read_to_string(backup.join("BACKUP_MANIFEST.json"))?)?;
    let expected: BTreeSet<String> = manifest
        .get("files")
        .and_then(|files| files.as_array())
        .expect("backup manifest lists files")
        .iter()
        .map(|entry| {
            entry
                .get("path")
                .and_then(|path| path.as_str())
                .expect("manifest entry has a path")
                .to_string()
        })
        .collect();
    assert!(expected.contains("segments/a"), "{expected:?}");
    assert!(expected.contains("MANIFEST"), "{expected:?}");
    let mut actual = BTreeSet::new();
    files_under(&target, &target, &mut actual)?;
    assert!(actual.remove(DATA_DIR_LOCK_FILE), "restore must keep its lock file: {actual:?}");
    assert_eq!(actual, expected, "target must hold exactly the manifest files");
    for rel in &expected {
        assert_eq!(fs::read(target.join(rel))?, fs::read(backup.join(rel))?, "{rel}");
    }
    assert_eq!(fs::read(target.join("segments/a"))?, b"good");
    // No stray (even empty) top-level directories survive the swap.
    let mut top_level: BTreeSet<String> = fs::read_dir(&target)?
        .map(|e| e.map(|e| e.file_name().to_string_lossy().into_owned()))
        .collect::<std::io::Result<_>>()?;
    assert!(top_level.remove(DATA_DIR_LOCK_FILE));
    let expected_top: BTreeSet<String> = expected
        .iter()
        .map(|rel| rel.split('/').next().unwrap_or_default().to_string())
        .collect();
    assert_eq!(top_level, expected_top);
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[test]
fn legacy_interrupted_directory_swap_cannot_silently_open_an_empty_db() -> trajectdb::Result<()> {
    let root = std::env::temp_dir().join(format!("tra134-{}", SpanId::new_random().to_hex()));
    let target = root.join("db");
    let backup = root.join("backup");
    let old = root.join(".trajectdb_restore_old_1_1");
    let staging = root.join(".trajectdb_restore_staging_1_1");
    let db = TrajectDb::open_path(&target)?;
    db.query("CREATE TABLE t (id Int64) ENGINE = MergeTree ORDER BY id")?;
    db.query("INSERT INTO t VALUES (1),(2)")?;
    db.backup_to(&backup)?;
    db.query("INSERT INTO t VALUES (3)")?;
    db.flush()?;
    drop(db);
    fs::rename(&target, &old)?;
    restore_backup(&backup, &staging)?;
    let error = TrajectDb::open_path(&target)
        .err()
        .expect("must flag ambiguous legacy swap");
    assert!(error.to_string().contains(".trajectdb_restore_old_1_1"));
    assert!(!target.exists());
    restore_backup(&backup, &target)?;
    let restored = TrajectDb::open_path(&target)?;
    assert_eq!(
        restored.query("SELECT count() FROM t")?.rows[0][0].as_u64(),
        Some(2)
    );
    drop(restored);
    // Older directory names do not identify the destination. The newer data may belong
    // to a different instance and must survive manual restoration from the backup.
    let previous = TrajectDb::open_path(&old)?;
    assert_eq!(
        previous.query("SELECT count() FROM t")?.rows[0][0].as_u64(),
        Some(3)
    );
    drop(previous);
    fs::remove_dir_all(root)?;
    Ok(())
}
