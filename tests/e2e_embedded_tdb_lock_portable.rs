//!  portable lock coverage for embedded `.tdb` handles.
//!
//! `LockedBundle::acquire` (src/storage/bundle.rs) holds `flock` on Unix and
//! `LockFileEx` on Windows. The SIGKILL suite in
//! `e2e_embedded_tdb_lock_recovery.rs` is Unix-only. This file uses only
//! `std`, so on a Windows build of `suite_storage` the same checks exercise the
//! `LockFileEx` branch. (Other `suite_storage` modules do not build on Windows
//! yet; `storage::bundle::tests` covers `LockFileEx` from `cargo test --lib`.)
//! `Child::kill` is SIGKILL on Unix and TerminateProcess on Windows. Neither
//! lets the child run close or Drop.

use std::ffi::{CStr, CString};
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use trajectdb::ffi::{
    TrajectDbHandle, trajectdb_close, trajectdb_free_string, trajectdb_ingest_spans_json,
    trajectdb_last_error, trajectdb_open, trajectdb_query_json,
};

const CHILD_MODE_ENV: &str = "TRA76P_CHILD_MODE";
const TDB_PATH_ENV: &str = "TRA76P_TDB_PATH";
const HELD_MARKER: &str = "TRA76P_HELD";
/// Exit code of a helper the parent never terminated.
const CHILD_TIMEOUT_EXIT: i32 = 3;

fn unique_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_tra76p_{}_{}_{}",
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

fn last_err_string() -> String {
    unsafe {
        let p = trajectdb_last_error();
        if p.is_null() {
            String::new()
        } else {
            CStr::from_ptr(p).to_string_lossy().into_owned()
        }
    }
}

fn query_span_count(h: *mut TrajectDbHandle) -> u64 {
    let sql = CString::new("SELECT COUNT(*) AS n FROM spans").unwrap();
    unsafe {
        let res = trajectdb_query_json(h, sql.as_ptr());
        assert!(!res.is_null(), "query failed: {}", last_err_string());
        let s = CStr::from_ptr(res).to_string_lossy().into_owned();
        trajectdb_free_string(res);
        let idx = s.find("\"n\":").unwrap_or_else(|| panic!("unexpected query json: {s}"));
        let rest = &s[idx + 4..];
        let end = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
        rest[..end].parse::<u64>().unwrap_or_else(|e| panic!("parse count from {s}: {e}"))
    }
}

fn ingest_one_span(h: *mut TrajectDbHandle, idx: u64) {
    let payload = format!(
        r#"[{{"trace_id":"{:032x}","span_id":"{:016x}","name":"tra76p-span-{idx}"}}]"#,
        idx + 1,
        idx + 1
    );
    let c = CString::new(payload).unwrap();
    unsafe {
        let res = trajectdb_ingest_spans_json(h, c.as_ptr());
        assert!(!res.is_null(), "ingest failed: {}", last_err_string());
        trajectdb_free_string(res);
    }
}

/// Entries a closed handle must not leave next to `<stem>.tdb`: workspaces,
/// retired snapshots and pack temporaries. Only the bundle and its lock sidecar stay.
fn leftover_entries(parent: &Path, stem: &str) -> Vec<String> {
    let hidden = format!(".{stem}.tdb.");
    let sidecar = format!(".{stem}.tdb.lock");
    let pack_tmp = format!("{stem}.tdb.tmp.");
    fs::read_dir(parent)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter_map(|e| e.file_name().to_str().map(str::to_owned))
        .filter(|n| (n.starts_with(&hidden) && *n != sidecar) || n.starts_with(&pack_tmp))
        .collect()
}

/// Reopen after the holder was terminated. Unix releases `flock` before
/// `wait()` returns, so Unix gets no retry. Windows releases a terminated
/// process's byte-range locks asynchronously, so it gets a short bounded retry
/// on lock contention only. Any other error fails at once.
fn open_after_kill(c_path: &CString) -> *mut TrajectDbHandle {
    let grace = if cfg!(windows) {
        Duration::from_secs(10)
    } else {
        Duration::ZERO
    };
    let deadline = Instant::now() + grace;
    loop {
        let h = unsafe { trajectdb_open(c_path.as_ptr()) };
        if !h.is_null() {
            return h;
        }
        let err = last_err_string();
        if !err.contains("already locked") || Instant::now() >= deadline {
            panic!("TRA-76: reopen after the holder was killed failed: {err}");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Never leave a lock holder running if an assertion fails first.
struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Child entry point invoked via `std::env::current_exe()` when `TRA76P_CHILD_MODE` is set.
#[test]
fn portable_lock_child_helper() {
    let Ok(mode) = std::env::var(CHILD_MODE_ENV) else {
        return; // Normal test run: no-op.
    };
    let tdb_path = std::env::var(TDB_PATH_ENV).unwrap();
    let c_path = CString::new(tdb_path.as_str()).unwrap();
    match mode.as_str() {
        "ingest_and_hold" => {
            let h = unsafe { trajectdb_open(c_path.as_ptr()) };
            assert!(!h.is_null(), "child open failed: {}", last_err_string());
            ingest_one_span(h, 1);
            println!("{HELD_MARKER}");
            std::io::Write::flush(&mut std::io::stdout()).unwrap();
            // Never close the handle: the parent terminates this process
            // while it holds the lock. Exit on our own only if it never does.
            std::thread::sleep(Duration::from_secs(120));
            std::process::exit(CHILD_TIMEOUT_EXIT);
        }
        other => panic!("unknown {CHILD_MODE_ENV}: {other}"),
    }
}

#[test]
fn killed_holder_releases_lock_and_unsaved_span_is_recovered() {
    let dir = unique_dir("kill");
    let tdb_path = dir.join("k.tdb");
    let c_path = CString::new(tdb_path.to_str().unwrap()).unwrap();
    let exact = match module_path!().split_once("::") {
        Some((_, mod_path)) => format!("{mod_path}::portable_lock_child_helper"),
        None => "portable_lock_child_helper".to_string(),
    };
    let mut holder = KillOnDrop(
        Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &exact, "--nocapture"])
            .env(CHILD_MODE_ENV, "ingest_and_hold")
            .env(TDB_PATH_ENV, &tdb_path)
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn child"),
    );

    let mut reader = BufReader::new(holder.0.stdout.take().unwrap());
    let mut held = false;
    let mut line = String::new();
    while reader.read_line(&mut line).unwrap() > 0 {
        if line.trim() == HELD_MARKER {
            held = true;
            break;
        }
        line.clear();
    }
    assert!(held, "child must open the bundle and ingest before the parent probes the lock");

    // A live handle in another process excludes this one.
    let blocked = unsafe { trajectdb_open(c_path.as_ptr()) };
    let err = last_err_string();
    assert!(
        blocked.is_null(),
        "TRA-76: open must fail while another process holds the handle"
    );
    assert!(
        err.contains("already locked"),
        "TRA-76: expected 'already locked' while another process holds the handle, got: {err}"
    );

    // Terminate the holder without letting it close or pack.
    holder.0.kill().expect("kill holder");
    let status = holder.0.wait().unwrap();
    assert!(
        !status.success() && status.code() != Some(CHILD_TIMEOUT_EXIT),
        "holder must be terminated by the parent, got {status:?}"
    );
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(status.signal(), Some(9), "holder must die by SIGKILL");
    }

    // The OS released the lock: no manual cleanup, and the killed holder's
    // acknowledged span is recovered from its workspace.
    let h = open_after_kill(&c_path);
    assert_eq!(
        query_span_count(h),
        1,
        "TRA-76: the killed holder's acknowledged span must be recovered"
    );
    assert_eq!(unsafe { trajectdb_close(h) }, 0, "close failed: {}", last_err_string());
    let leftovers = leftover_entries(&dir, "k");
    assert!(
        leftovers.is_empty(),
        "TRA-76: close must leave only the bundle and its sidecar, found {leftovers:?}"
    );
    assert!(tdb_path.is_file(), "close must publish the bundle");

    drop(reader);
    drop(holder);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn stale_sidecar_never_blocks_open_and_is_never_unlinked() {
    let dir = unique_dir("stale");
    let tdb_path = dir.join("s.tdb");
    let sidecar = dir.join(".s.tdb.lock");
    // Earlier native releases and crashed handles leave PID diagnostics here.
    // Only a live OS lock may block an open.
    fs::write(&sidecar, b"pid=4294967295\n").unwrap();

    let c_path = CString::new(tdb_path.to_str().unwrap()).unwrap();
    let h = unsafe { trajectdb_open(c_path.as_ptr()) };
    assert!(
        !h.is_null(),
        "TRA-76: a sidecar that no live handle locks must not block open: {}",
        last_err_string()
    );
    ingest_one_span(h, 7);
    assert_eq!(unsafe { trajectdb_close(h) }, 0, "close failed: {}", last_err_string());

    // Unlinking a sidecar that another opener may already hold would let two
    // handles lock different files.
    assert!(sidecar.is_file(), "TRA-76: close must leave the lock sidecar in place");
    let leftovers = leftover_entries(&dir, "s");
    assert!(
        leftovers.is_empty(),
        "TRA-76: close must leave only the bundle and its sidecar, found {leftovers:?}"
    );

    let h = unsafe { trajectdb_open(c_path.as_ptr()) };
    assert!(!h.is_null(), "reopen after close failed: {}", last_err_string());
    assert_eq!(query_span_count(h), 1, "TRA-76: the saved span must survive close and reopen");
    assert_eq!(unsafe { trajectdb_close(h) }, 0, "close failed: {}", last_err_string());

    let _ = fs::remove_dir_all(&dir);
}
