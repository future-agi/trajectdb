use std::fs;
use trajectdb::SpanId;
use trajectdb::storage::backup::{create_backup, restore_backup, verify_backup};

#[test]
fn repeat_backup_never_damages_the_last_verified_generation() -> trajectdb::Result<()> {
    let dir = std::env::temp_dir().join(format!("tra246-{}", SpanId::new_random().to_hex()));
    let src = dir.join("db");
    let dst = dir.join("backup");
    fs::create_dir_all(src.join("custom_tables"))?;
    fs::create_dir_all(src.join("wal"))?;
    fs::create_dir_all(&dst)?;
    fs::write(src.join("MANIFEST"), "v1")?;
    fs::write(src.join("custom_tables/catalog.json"), "cat-v1")?;
    fs::write(src.join("wal/seg_1"), "wal")?;
    let first = create_backup(&src, &dst)?;
    verify_backup(&dst)?;
    let manifest = fs::read(dst.join("BACKUP_MANIFEST.json"))?;
    fs::write(src.join("MANIFEST"), "v2-longer")?;
    fs::write(src.join("custom_tables/catalog.json"), "cat-v2-longer")?;
    #[cfg(unix)]
    std::os::unix::fs::symlink("unavailable", src.join("wal/zz_missing"))?;
    let err = create_backup(&src, &dst).expect_err("a previous backup cannot be overwritten");
    assert_eq!(verify_backup(&dst)?.created_ns, first.created_ns);
    assert!(err.to_string().contains("unchanged"), "{err}");
    assert_eq!(fs::read(dst.join("BACKUP_MANIFEST.json"))?, manifest);
    let restored = dir.join("restored");
    restore_backup(&dst, &restored)?;
    assert_eq!(fs::read(restored.join("MANIFEST"))?, b"v1");
    assert_eq!(
        fs::read(restored.join("custom_tables/catalog.json"))?,
        b"cat-v1"
    );
    fs::remove_dir_all(dir)?;
    Ok(())
}
