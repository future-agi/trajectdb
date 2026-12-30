
use std::ffi::CStr;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use trajectdb::codec::json::JsonValue;
use trajectdb::edge_abi::{
    traject_edge_close, traject_edge_exec_json, traject_edge_free_str, traject_edge_last_error,
    traject_edge_open, traject_edge_open_persistent,
};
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

fn record(db: &mut TrajectEdgeDb, id: &str) {
    db.ingest_span(EdgeSpan {
        trace_id: "run".into(),
        span_id: id.into(),
        name: "step".into(),
        ..Default::default()
    })
    .expect("ingest");
    db.sync_wal().expect("flush WAL");
}

fn assert_busy(result: trajectdb::Result<TrajectEdgeDb>) {
    assert_busy_with(result, "already open");
}

fn assert_busy_with(result: trajectdb::Result<TrajectEdgeDb>, reason: &str) {
    let err = result.expect_err("second writer must fail");
    assert!(err.to_string().contains(reason), "{err}");
}

#[test]
fn second_open_in_this_process_names_this_process() {
    let dir = TestDir::new("same_process");
    let path = dir.0.join("demo.tedge");
    let _owner = TrajectEdgeDb::open_persistent(&path).expect("open");
    let err = TrajectEdgeDb::open_persistent(&path)
        .expect_err("second writer must fail")
        .to_string();
    assert!(err.contains("is already open in this process"), "{err}");
    assert!(!err.contains("another process"), "{err}");
}

#[test]
fn single_writer_survives_checkpoint_and_wal_only_reopen() {
    let dir = TestDir::new("reopen");
    let path = dir.0.join("one.tedge");
    let mut owner = TrajectEdgeDb::open_persistent(&path).expect("open");
    let mut other = TrajectEdgeDb::open_persistent(dir.0.join("two.tedge")).expect("distinct path");
    record(&mut owner, "first");
    record(&mut other, "independent");
    owner.checkpoint().expect("checkpoint");
    drop(owner);
    let mut next = TrajectEdgeDb::open_persistent(&path).expect("reopen snapshot");
    assert_eq!(next.sync_manifest().span_ids, ["first"]);
    record(&mut next, "second");
    drop(next);
    let recovered = TrajectEdgeDb::open_persistent(&path).expect("replay WAL");
    assert_eq!(recovered.sync_manifest().span_ids, ["first", "second"]);
    assert_eq!(other.sync_manifest().span_ids, ["independent"]);
}

#[test]
fn duplicate_open_fails_before_first_append_and_after_checkpoint() {
    let dir = TestDir::new("duplicate");
    let path = dir.0.join("demo.tedge");
    let mut owner = TrajectEdgeDb::open_persistent_with_options(&path, true, 0).expect("open");
    assert_busy(TrajectEdgeDb::open_persistent(&path));
    record(&mut owner, "first");
    owner.checkpoint().expect("checkpoint");
    assert_busy(TrajectEdgeDb::open_persistent(&path));
    drop(owner);
    let next = TrajectEdgeDb::open_persistent(&path).expect("released");
    assert_eq!(next.sync_manifest().span_ids, ["first"]);
}

#[test]
fn encrypted_writer_reserves_both_paths_and_releases_on_error() {
    let dir = TestDir::new("encrypted");
    let path = dir.0.join("encrypted.tedge");
    let wal = TrajectEdgeDb::wal_path_for(&path);
    let other = dir.0.join("other.tedge");
    let key = [7; 32];
    let mut owner = TrajectEdgeDb::open_persistent_encrypted(&path, key).expect("open");
    assert_busy(TrajectEdgeDb::open_persistent_encrypted(&path, key));
    assert_busy(TrajectEdgeDb::open_persistent(&path));
    assert_busy(TrajectEdgeDb::open_with_wal_encrypted(
        &path,
        dir.0.join("other.wal"),
        key,
    ));
    assert_busy(TrajectEdgeDb::open_with_wal_encrypted(&other, &wal, key));
    assert!(!other.exists(), "lock the WAL before creating a snapshot");
    let _independent =
        TrajectEdgeDb::open_persistent(&other).expect("failed open released snapshot");
    record(&mut owner, "first");
    drop(owner);
    assert!(TrajectEdgeDb::open_persistent_encrypted(&path, [8; 32]).is_err());
    let next =
        TrajectEdgeDb::open_persistent_encrypted(&path, key).expect("replay after failed open");
    assert_eq!(next.sync_manifest().span_ids, ["first"]);
}

#[cfg(unix)]
#[test]
fn snapshot_symlink_resolves_to_the_same_owner_and_wal() {
    let dir = TestDir::new("alias");
    let path = dir.0.join("demo.tedge");
    let alias = dir.0.join("alias.tedge");
    let mut owner = TrajectEdgeDb::open_persistent(&path).expect("open");
    std::os::unix::fs::symlink(&path, &alias).expect("snapshot alias");
    assert_busy(TrajectEdgeDb::open_persistent(&alias));
    record(&mut owner, "first");
    drop(owner);
    let next = TrajectEdgeDb::open_persistent(&alias).expect("open via alias");
    assert_eq!(next.sync_manifest().span_ids, ["first"]);
}

#[test]
fn clone_cannot_append_checkpoint_or_save_over_the_owner() {
    let dir = TestDir::new("clone");
    let path = dir.0.join("demo.tedge");
    let mut owner = TrajectEdgeDb::open_persistent(&path).expect("open");
    record(&mut owner, "first");
    let before = owner.export_wal_bytes().unwrap();
    let mut copy = owner.clone();
    record(&mut copy, "copy");
    copy.checkpoint().expect("in-memory checkpoint");
    assert_eq!(owner.export_wal_bytes().unwrap(), before);
    assert!(!copy.wal_stats().persistent_file);
    assert!(copy.save_file(&path).is_err());
    drop(owner);
    let next = TrajectEdgeDb::open_persistent(&path).expect("clone holds no lock");
    assert_eq!(next.sync_manifest().span_ids, ["first"]);
}

#[test]
fn checkpoint_preserves_unexpected_wal_bytes_and_old_snapshot() {
    let dir = TestDir::new("length");
    let path = dir.0.join("demo.tedge");
    let wal = TrajectEdgeDb::wal_path_for(&path);
    let mut owner = TrajectEdgeDb::open_persistent(&path).expect("open");
    record(&mut owner, "first");
    let old_snapshot = fs::read(&path).expect("snapshot");
    let original = fs::read(&wal).expect("original WAL");
    let mut external = fs::OpenOptions::new().append(true).open(&wal).expect("open WAL");
    external.write_all(b"extra").expect("extend WAL");
    let extended = fs::read(&wal).expect("WAL");
    assert!(owner.checkpoint().is_err());
    let error = owner.wal_stats().last_error.expect("checkpoint error");
    assert!(error.contains("WAL length changed"), "{error}");
    assert_eq!(fs::read(&wal).expect("untouched WAL"), extended);
    assert_eq!(fs::read(&path).expect("old snapshot"), old_snapshot);
    // Even on the error recovery path, use the owner's cursor, not the new length.
    fs::write(&wal, b"x").expect("shorten WAL");
    assert!(owner.checkpoint().is_err());
    assert_eq!(fs::metadata(&wal).expect("short WAL").len(), 1);
    assert_eq!(owner.wal_stats().total_checkpoints, 0);
    fs::write(&wal, original).expect("restore the owner's WAL");
    owner.checkpoint().expect("checkpoint after repair");
    assert!(owner.wal_stats().last_error.is_none());
}

#[test]
fn c_open_excludes_json_open_until_close_and_replacement() {
    let dir = TestDir::new("abi");
    let path = dir.0.join("demo.tedge");
    let other = dir.0.join("other.tedge");
    let path_str = path.to_str().expect("UTF-8 test path");
    let handle = traject_edge_open();
    assert!(!handle.is_null());
    // SAFETY: the path and request strings live across their calls, both handles
    // are used serially until close, and each successful JSON result is freed once.
    unsafe {
        let owner = traject_edge_open_persistent(
            path_str.as_ptr().cast(),
            path_str.len(),
            std::ptr::null(),
            0,
            1,
            0,
        );
        assert!(!owner.is_null());
        let open = |p: &Path| {
            let quoted = JsonValue::String(p.to_str().expect("UTF-8 test path").into())
                .to_canonical_string();
            let req = format!(r#"{{"op":"open_persistent","path":{quoted}}}"#);
            traject_edge_exec_json(handle, req.as_ptr().cast(), req.len())
        };
        let expect_busy = || {
            assert!(open(&path).is_null());
            let error = traject_edge_last_error();
            assert!(!error.is_null());
            assert!(CStr::from_ptr(error).to_string_lossy().contains("already open"));
        };
        let open_ok = |target: &Path| {
            let result = open(target);
            assert!(!result.is_null());
            traject_edge_free_str(result);
        };
        expect_busy();
        traject_edge_close(owner);
        open_ok(&path);
        // In-place reopen of the same path fails without releasing the current owner.
        expect_busy();
        assert_busy(TrajectEdgeDb::open_persistent(&path));
        open_ok(&other);
        let _released =
            TrajectEdgeDb::open_persistent(&path).expect("replacement released first path");
        assert_busy(TrajectEdgeDb::open_persistent(&other));
        traject_edge_close(handle);
    }
    TrajectEdgeDb::open_persistent(&other).expect("close released second path");
}

#[test]
fn writer_lock_released_after_process_kill() {
    const CHILD_DIR: &str = "EDGE_WRITER_LOCK_CHILD_DIR";
    if let Some(dir) = std::env::var_os(CHILD_DIR) {
        let dir = PathBuf::from(dir);
        let mut owner = TrajectEdgeDb::open_persistent(dir.join("demo.tedge")).expect("child open");
        record(&mut owner, "first");
        fs::write(dir.join("ready"), b"ready").expect("signal parent");
        std::thread::sleep(Duration::from_secs(60));
        drop(owner);
        return;
    }

    let dir = TestDir::new("process");
    let path = dir.0.join("demo.tedge");
    let ready = dir.0.join("ready");
    let exact = match module_path!().split_once("::") {
        Some((_, mod_path)) => format!("{mod_path}::writer_lock_released_after_process_kill"),
        None => "writer_lock_released_after_process_kill".to_string(),
    };
    let mut child = Command::new(std::env::current_exe().expect("test executable"))
        .args(["--exact", &exact])
        .env(CHILD_DIR, &dir.0)
        .spawn()
        .expect("start writer");
    let deadline = Instant::now() + Duration::from_secs(15);
    while !ready.exists() && Instant::now() < deadline && matches!(child.try_wait(), Ok(None)) {
        std::thread::sleep(Duration::from_millis(10));
    }
    let attempted = ready.exists().then(|| TrajectEdgeDb::open_persistent(&path));
    let killed = child.kill();
    let status = child.wait().expect("reap writer");
    killed.expect("kill live writer");
    assert!(!status.success());
    assert_busy_with(
        attempted.expect("child never announced its lock"),
        "is already open by another process (its lock file is held)",
    );
    let next = TrajectEdgeDb::open_persistent(&path).expect("no stale lock after kill");
    assert_eq!(next.sync_manifest().span_ids, ["first"]);
}

#[cfg(unix)]
#[test]
fn forked_child_closing_the_handle_keeps_the_owner_lock() {
    unsafe extern "C" {
        fn fork() -> i32;
        fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
        fn _exit(code: i32) -> !;
    }
    const CHILD_DIR: &str = "EDGE_WRITER_LOCK_FORK_DIR";
    if let Some(dir) = std::env::var_os(CHILD_DIR) {
        let dir = PathBuf::from(dir);
        let mut owner = TrajectEdgeDb::open_persistent(dir.join("demo.tedge")).expect("child open");
        record(&mut owner, "first");
        // SAFETY: the fork child only drops the inherited handle and exits; the parent waits for it.
        unsafe {
            let pid = fork();
            if pid == 0 {
                drop(owner);
                _exit(0);
            }
            assert!(pid > 0, "fork");
            let mut status = -1;
            assert_eq!(waitpid(pid, &mut status, 0), pid);
            assert_eq!(status, 0, "the fork child must exit cleanly");
        }
        fs::write(dir.join("ready"), b"ready").expect("signal parent");
        std::thread::sleep(Duration::from_secs(60));
        drop(owner);
        return;
    }

    let dir = TestDir::new("fork");
    let path = dir.0.join("demo.tedge");
    let ready = dir.0.join("ready");
    let exact = match module_path!().split_once("::") {
        Some((_, mod_path)) => {
            format!("{mod_path}::forked_child_closing_the_handle_keeps_the_owner_lock")
        }
        None => "forked_child_closing_the_handle_keeps_the_owner_lock".to_string(),
    };
    let mut child = Command::new(std::env::current_exe().expect("test executable"))
        .args(["--exact", &exact])
        .env(CHILD_DIR, &dir.0)
        .spawn()
        .expect("start writer");
    let deadline = Instant::now() + Duration::from_secs(15);
    while !ready.exists() && Instant::now() < deadline && matches!(child.try_wait(), Ok(None)) {
        std::thread::sleep(Duration::from_millis(10));
    }
    let attempted = ready.exists().then(|| TrajectEdgeDb::open_persistent(&path));
    let killed = child.kill();
    child.wait().expect("reap writer");
    killed.expect("kill live writer");
    assert_busy_with(
        attempted.expect("child never announced its lock"),
        "is already open by another process (its lock file is held)",
    );
    let next = TrajectEdgeDb::open_persistent(&path).expect("no stale lock after kill");
    assert_eq!(next.sync_manifest().span_ids, ["first"]);
}
