//! Regression test: `TrajectEdgeDb::checkpoint()` / `save_file()` must fsync
//! the snapshot's parent directory (or `.` for a bare filename) AFTER renaming the
//! `.tedge` snapshot and BEFORE truncating `.tedge.wal`, aborting checkpoint before
//! WAL truncation if the directory sync fails.
//!
//! Uses only public APIs present on the pre-fix baseline.

#![cfg(all(unix, not(target_arch = "wasm32")))]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use trajectdb::edge::TrajectEdgeDb;

fn unique_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_tra42_{}_{}_{}",
        tag,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn checkpoint_requires_parent_dir_fsync_before_wal_truncate() {
    let dir = unique_dir("fullpath");
    let db_path = dir.join("agent.tedge");
    let wal_path = dir.join("agent.tedge.wal");

    let mut db = TrajectEdgeDb::open_persistent(&db_path).expect("open_persistent");
    let h1 = db.put_blob(b"tra42-payload-before-checkpoint").unwrap();
    let wal_len_before = fs::metadata(&wal_path).unwrap().len();
    assert!(wal_len_before > 0, "WAL must have frame before checkpoint");

    // Remove read permission from parent dir (0o300 = -wx------):
    // creating temp files, renaming onto agent.tedge, and opening agent.tedge.wal
    // with O_TRUNC all succeed on 0o300, ONLY File::open(parent_dir) fails with EACCES.
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o300)).unwrap();

    let ck_res = db.checkpoint();

    // Restore permissions immediately so cleanup and subsequent checks always work.
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();

    let err = ck_res.expect_err(
        "TRA-42: checkpoint() must fail when snapshot parent dir cannot be opened for fsync",
    );
    let msg = err.to_string().to_lowercase();
    assert!(
        msg.contains("permission denied") || msg.contains("eacces") || msg.contains("os error 13"),
        "TRA-42: expected PermissionDenied from parent dir open/fsync, got: {err}"
    );

    // Crucially, WAL must NOT have been truncated when parent dir sync failed.
    let wal_len_after_fail = fs::metadata(&wal_path).unwrap().len();
    assert_eq!(
        wal_len_after_fail, wal_len_before,
        "TRA-42: failed parent dir fsync must abort checkpoint BEFORE truncating WAL"
    );

    // Positive control: with 0o700 restored, checkpoint succeeds and truncates WAL cleanly.
    db.checkpoint()
        .expect("positive control: checkpoint succeeds on readable parent dir");
    assert_eq!(
        fs::metadata(&wal_path).unwrap().len(),
        0,
        "WAL must be truncated after successful checkpoint"
    );
    drop(db);

    let reopened = TrajectEdgeDb::open_persistent(&db_path).expect("reopen after checkpoint");
    assert_eq!(
        reopened.get_blob(&h1).unwrap().as_slice(),
        b"tra42-payload-before-checkpoint"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn bare_filename_checkpoint_syncs_dot_dir_before_wal_truncate() {
    let dir = unique_dir("bare");
    let orig_cwd = std::env::current_dir().unwrap();
    std::env::set_current_dir(&dir).unwrap();

    let result = std::panic::catch_unwind(|| {
        let mut db = TrajectEdgeDb::open_persistent("agent.tedge").expect("open bare filename");
        let h = db.put_blob(b"tra42-bare-filename-payload").unwrap();
        let wal_len_before = fs::metadata("agent.tedge.wal").unwrap().len();
        assert!(wal_len_before > 0);

        fs::set_permissions(".", fs::Permissions::from_mode(0o300)).unwrap();
        let ck_res = db.checkpoint();
        fs::set_permissions(".", fs::Permissions::from_mode(0o700)).unwrap();

        let err = ck_res.expect_err(
            "TRA-42: bare-filename checkpoint() must fail when '.' cannot be opened for fsync",
        );
        let msg = err.to_string().to_lowercase();
        assert!(
            msg.contains("permission denied")
                || msg.contains("eacces")
                || msg.contains("os error 13"),
            "TRA-42: expected PermissionDenied from '.' dir fsync, got: {err}"
        );
        assert_eq!(
            fs::metadata("agent.tedge.wal").unwrap().len(),
            wal_len_before,
            "TRA-42: bare-filename failed dir fsync must not truncate WAL"
        );

        // Positive control
        db.checkpoint()
            .expect("positive control: bare-filename checkpoint succeeds with 0o700");
        assert_eq!(fs::metadata("agent.tedge.wal").unwrap().len(), 0);
        drop(db);

        let reopened = TrajectEdgeDb::open_persistent("agent.tedge").expect("reopen bare");
        assert_eq!(
            reopened.get_blob(&h).unwrap().as_slice(),
            b"tra42-bare-filename-payload"
        );
    });

    let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    std::env::set_current_dir(&orig_cwd).unwrap();
    let _ = fs::remove_dir_all(&dir);
    if let Err(payload) = result {
        std::panic::resume_unwind(payload);
    }
}
