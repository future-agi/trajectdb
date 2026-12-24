//! Regression test: Embedded `.tdb` single-file mode must hold an OS-level
//! `flock` lock (released instantaneously on `SIGKILL`) and recover unsaved writes from
//! orphan `.<stem>.tdb.work.*` directories on the next open.
//!
//! Spawns real child processes and kills them with `SIGKILL` (never `mem::forget`).
//! Uses only public C-ABI symbols present on the pre-fix baseline.


use std::ffi::{CStr, CString};
use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use trajectdb::ffi::{
    trajectdb_close, trajectdb_free_string, trajectdb_ingest_spans_json, trajectdb_last_error,
    trajectdb_open, trajectdb_query_json, trajectdb_save,
};

unsafe extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
    fn geteuid() -> u32;
}

const SIGKILL: i32 = 9;

fn unique_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_tra76_{}_{}_{}",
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

fn query_span_count(h: *mut trajectdb::ffi::TrajectDbHandle) -> u64 {
    let sql = CString::new("SELECT COUNT(*) AS n FROM spans").unwrap();
    unsafe {
        let res = trajectdb_query_json(h, sql.as_ptr());
        assert!(!res.is_null(), "query failed: {}", last_err_string());
        let s = CStr::from_ptr(res).to_string_lossy().into_owned();
        trajectdb_free_string(res);
        // Extract integer from `"rows":[{"n":N}]`
        let idx = s.find("\"n\":").unwrap_or_else(|| panic!("unexpected query json: {s}"));
        let rest = &s[idx + 4..];
        let end = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
        rest[..end].parse::<u64>().unwrap_or_else(|e| panic!("parse count from {s}: {e}"))
    }
}

fn ingest_one_span(h: *mut trajectdb::ffi::TrajectDbHandle, idx: u64) {
    let payload = format!(
        r#"[{{"trace_id":"{:032x}","span_id":"{:016x}","name":"tra76-span-{idx}"}}]"#,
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

fn count_work_dirs(parent: &Path, stem: &str) -> usize {
    let prefix = format!(".{stem}.tdb.work.");
    fs::read_dir(parent)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.starts_with(&prefix))
        })
        .count()
}

/// Publish a bundle holding one span through a normal open, ingest and close.
/// Returns the bundle bytes so callers can check that an open leaves them unchanged.
fn save_one_span_bundle(tdb_path: &Path) -> Vec<u8> {
    let c_path = CString::new(tdb_path.to_str().unwrap()).unwrap();
    let h = unsafe { trajectdb_open(c_path.as_ptr()) };
    assert!(!h.is_null(), "seed open failed: {}", last_err_string());
    ingest_one_span(h, 1);
    assert_eq!(unsafe { trajectdb_close(h) }, 0, "seed close failed: {}", last_err_string());
    fs::read(tdb_path).unwrap()
}

/// Child entry point invoked via `std::env::current_exe()` when `TRA76_CHILD_MODE` is set.
#[test]
fn lock_recovery_child_helper() {
    let Ok(mode) = std::env::var("TRA76_CHILD_MODE") else {
        return; // Normal test run: no-op.
    };
    let tdb_path = std::env::var("TRA76_TDB_PATH").unwrap();
    let c_path = CString::new(tdb_path.as_str()).unwrap();

    match mode.as_str() {
        "ingest_and_sigkill" => {
            let h = unsafe { trajectdb_open(c_path.as_ptr()) };
            assert!(!h.is_null(), "child open failed: {}", last_err_string());
            ingest_one_span(h, 1);
            println!("INGESTED:1");
            let _ = std::io::Write::flush(&mut std::io::stdout());
            unsafe {
                kill(std::process::id() as i32, SIGKILL);
            }
            loop {
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
        }
        "ingest_save_and_sigkill" => {
            let h = unsafe { trajectdb_open(c_path.as_ptr()) };
            assert!(!h.is_null(), "child open failed: {}", last_err_string());
            ingest_one_span(h, 1);
            // save() packs the workspace into the bundle and keeps the workspace,
            // so the kill below leaves the state of a kill between pack and retire.
            assert_eq!(
                unsafe { trajectdb_save(h) },
                0,
                "child save failed: {}",
                last_err_string()
            );
            println!("SAVED:1");
            let _ = std::io::Write::flush(&mut std::io::stdout());
            unsafe {
                kill(std::process::id() as i32, SIGKILL);
            }
            loop {
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
        }
        "hold_lock_and_test_inproc" => {
            let h1 = unsafe { trajectdb_open(c_path.as_ptr()) };
            assert!(!h1.is_null(), "child h1 open failed: {}", last_err_string());
            // Second open inside the SAME process must fail with "already locked".
            let h2 = unsafe { trajectdb_open(c_path.as_ptr()) };
            assert!(h2.is_null(), "second in-process open must fail while h1 is held");
            let err = last_err_string();
            assert!(
                err.contains("already locked"),
                "expected 'already locked' on second in-proc open, got: {err}"
            );
            println!("LOCKED_OK");
            let _ = std::io::Write::flush(&mut std::io::stdout());
            // Wait until parent SIGKILLs us.
            loop {
                std::thread::sleep(std::time::Duration::from_secs(60));
            }
        }
        "loop_ingest" => {
            let base: u64 = std::env::var("TRA76_BASE_IDX").unwrap().parse().unwrap();
            let h = unsafe { trajectdb_open(c_path.as_ptr()) };
            assert!(!h.is_null(), "child loop open failed: {}", last_err_string());
            // The parent selects the interruption time. Continue ingesting
            // while it waits for a random point in the next operation.
            for i in 0..10_000 {
                ingest_one_span(h, base + i);
                println!("ACK:{}", i + 1);
                std::io::Write::flush(&mut std::io::stdout()).unwrap();
            }
            panic!("parent never interrupted the ingest loop");
        }
        "legacy_writer_and_sigkill" => {
            // An older native release unpacked the bundle straight into
            // `.<stem>.tdb.work.<pid>.<seq>`, opened that directory and wrote there.
            let tdb = Path::new(&tdb_path);
            let stem = tdb.file_stem().unwrap().to_str().unwrap();
            let legacy = tdb.with_file_name(format!(".{stem}.tdb.work.{}.0", std::process::id()));
            trajectdb::unpack_tdb_to_dir(tdb, &legacy).unwrap();
            let c_dir = CString::new(legacy.to_str().unwrap()).unwrap();
            let h = unsafe { trajectdb_open(c_dir.as_ptr()) };
            assert!(!h.is_null(), "child legacy open failed: {}", last_err_string());
            ingest_one_span(h, 2);
            println!("LEGACY:{}", legacy.display());
            let _ = std::io::Write::flush(&mut std::io::stdout());
            unsafe {
                kill(std::process::id() as i32, SIGKILL);
            }
            loop {
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
        }
        other => panic!("unknown TRA76_CHILD_MODE: {other}"),
    }
}

#[test]
fn a_and_b_sigkill_recovers_lock_and_unsaved_span_and_cleans_work_dir() {
    let dir = unique_dir("ab");
    let tdb_path = dir.join("a.tdb");
    let exe = std::env::current_exe().unwrap();

    let exact = match module_path!().split_once("::") {
        Some((_, mod_path)) => format!("{mod_path}::lock_recovery_child_helper"),
        None => "lock_recovery_child_helper".to_string(),
    };
    let mut child = Command::new(&exe)
        .args(["--exact", &exact, "--nocapture"])
        .env("TRA76_CHILD_MODE", "ingest_and_sigkill")
        .env("TRA76_TDB_PATH", &tdb_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn child");

    let reader = BufReader::new(child.stdout.take().unwrap());
    let mut saw_ingested = false;
    for line in reader.lines().map_while(Result::ok) {
        if line.trim() == "INGESTED:1" {
            saw_ingested = true;
        }
    }
    let status = child.wait().unwrap();
    assert!(saw_ingested, "child must have reported INGESTED:1 before SIGKILL");
    assert_eq!(status.signal(), Some(SIGKILL));

    // Acceptance A: Parent's open MUST succeed with NO manual cleanup!
    let c_path = CString::new(tdb_path.to_str().unwrap()).unwrap();
    let h = unsafe { trajectdb_open(c_path.as_ptr()) };
    assert!(
        !h.is_null(),
        "TRA-76 (A): reopen after child SIGKILL failed: {}",
        last_err_string()
    );

    // Acceptance B: COUNT(*) == 1 and after close no .a.tdb.work.* dir remains!
    let count = query_span_count(h);
    assert_eq!(
        count, 1,
        "TRA-76 (B): unsaved span from SIGKILLed child must be recovered"
    );
    let rc = unsafe { trajectdb_close(h) };
    assert_eq!(rc, 0, "close failed: {}", last_err_string());
    assert_eq!(
        count_work_dirs(&dir, "a"),
        0,
        "TRA-76 (B): no .a.tdb.work.* dir may remain after close"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn d_live_process_lock_blocks_second_process_and_inproc_then_releases_on_sigkill() {
    let dir = unique_dir("lock_d");
    let tdb_path = dir.join("d.tdb");
    let exe = std::env::current_exe().unwrap();

    let exact = match module_path!().split_once("::") {
        Some((_, mod_path)) => format!("{mod_path}::lock_recovery_child_helper"),
        None => "lock_recovery_child_helper".to_string(),
    };
    let mut child = Command::new(&exe)
        .args(["--exact", &exact, "--nocapture"])
        .env("TRA76_CHILD_MODE", "hold_lock_and_test_inproc")
        .env("TRA76_TDB_PATH", &tdb_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn child");

    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut locked_ok = false;
    let mut line = String::new();
    while reader.read_line(&mut line).unwrap() > 0 {
        if line.trim() == "LOCKED_OK" {
            locked_ok = true;
            break;
        }
        line.clear();
    }
    assert!(locked_ok, "child failed to acquire lock and verify in-process rejection");

    // While child holds lock, parent's open MUST fail with "already locked".
    let c_path = CString::new(tdb_path.to_str().unwrap()).unwrap();
    let h_blocked = unsafe { trajectdb_open(c_path.as_ptr()) };
    assert!(
        h_blocked.is_null(),
        "TRA-76 (D): parent open must fail while child holds live flock"
    );
    let err = last_err_string();
    assert!(
        err.contains("already locked"),
        "TRA-76 (D): expected 'already locked' error, got: {err}"
    );

    // SIGKILL child -> OS kernel releases flock immediately -> parent's open MUST succeed!
    child.kill().unwrap();
    assert_eq!(child.wait().unwrap().signal(), Some(SIGKILL));

    let h_ok = unsafe { trajectdb_open(c_path.as_ptr()) };
    assert!(
        !h_ok.is_null(),
        "TRA-76 (D): parent open must succeed after child SIGKILL: {}",
        last_err_string()
    );
    assert_eq!(unsafe { trajectdb_close(h_ok) }, 0);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn c_repeated_sigkill_loop_preserves_every_acknowledged_span() {
    let dir = unique_dir("loop_c");
    let tdb_path = dir.join("c.tdb");
    let exe = std::env::current_exe().unwrap();
    let c_path = CString::new(tdb_path.to_str().unwrap()).unwrap();

    let mut seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64;
    eprintln!("TRA-76 ingest timing seed {seed}");
    let mut previous = 0;
    let mut total_acknowledged = 0;
    for iter in 0..100u64 {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let stop_after = 1 + seed % 4;
        let exact = match module_path!().split_once("::") {
            Some((_, mod_path)) => format!("{mod_path}::lock_recovery_child_helper"),
            None => "lock_recovery_child_helper".to_string(),
        };
        let mut child = Command::new(&exe)
            .args(["--exact", &exact, "--nocapture"])
            .env("TRA76_CHILD_MODE", "loop_ingest")
            .env("TRA76_TDB_PATH", &tdb_path)
            // A crash may persist the next unreported row. Use disjoint IDs.
            .env("TRA76_BASE_IDX", (iter * 10_000).to_string())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn child");

        let reader = BufReader::new(child.stdout.take().unwrap());
        let mut acked = 0;
        for line in reader.lines() {
            if let Some(n) = line.unwrap().trim().strip_prefix("ACK:") {
                let n = n.parse::<u64>().unwrap();
                assert_eq!(n, acked + 1);
                acked = n;
                if acked == stop_after {
                    std::thread::sleep(std::time::Duration::from_micros((seed >> 8) % 250));
                    child.kill().expect("kill ingesting child");
                }
                // Drain any additional acknowledgements still in the pipe.
            }
        }
        assert_eq!(child.wait().unwrap().signal(), Some(SIGKILL));
        assert!(acked >= stop_after);
        total_acknowledged += acked;
        let h = unsafe { trajectdb_open(c_path.as_ptr()) };
        assert!(
            !h.is_null(),
            "TRA-76 (C) iter {iter}: reopen failed after SIGKILL: {}",
            last_err_string()
        );
        let actual = query_span_count(h);
        assert!(
            actual >= previous + acked,
            "TRA-76 (C) iter {iter}: expected COUNT(*) >= {}, got {actual}",
            previous + acked
        );
        previous = actual;
        assert_eq!(unsafe { trajectdb_close(h) }, 0, "{}", last_err_string());
        assert_eq!(
            count_work_dirs(&dir, "c"),
            0,
            "TRA-76 (C) iter {iter}: orphan work dir leaked after close"
        );
    }
    assert!(total_acknowledged >= 100);
    eprintln!("TRA-76: 100 SIGKILLs, {total_acknowledged} acknowledgements, {previous} recovered");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn non_contention_io_error_is_not_misreported_as_already_locked() {
    use std::os::unix::fs::PermissionsExt;

    // Root bypasses directory permission bits, so this EACCES cannot be produced.
    // lock_sidecar_directory_error_is_not_misreported_as_already_locked
    // checks a non-contention error for every user, including root.
    if unsafe { geteuid() } == 0 {
        eprintln!("TRA-76: skipping the EACCES check because the test runs as root");
        return;
    }

    let dir = unique_dir("ioerr");
    let tdb_path = dir.join("ro.tdb");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();

    let c_path = CString::new(tdb_path.to_str().unwrap()).unwrap();
    let h = unsafe { trajectdb_open(c_path.as_ptr()) };
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();

    assert!(h.is_null(), "open in read-only dir must fail");
    let err = last_err_string().to_lowercase();
    assert!(
        !err.contains("already locked"),
        "TRA-76: EACCES must NOT be misreported as 'already locked', got: {err}"
    );
    assert!(
        err.contains("permission denied") || err.contains("os error 13"),
        "TRA-76: expected PermissionDenied error, got: {err}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn multiple_orphans_are_named_and_retained() {
    let dir = unique_dir("ambiguous");
    let orphan_a = dir.join(".cases.tdb.work.1.0");
    let orphan_b = dir.join(".cases.tdb.work.2.0");
    for path in [&orphan_a, &orphan_b] {
        fs::create_dir(path).unwrap();
    }
    let c_path = CString::new(dir.join("cases.tdb").to_str().unwrap()).unwrap();
    let db = unsafe { trajectdb_open(c_path.as_ptr()) };
    assert!(db.is_null(), "must never choose an orphan implicitly");
    let error = last_err_string();
    for path in [&orphan_a, &orphan_b] {
        assert!(error.contains(path.to_str().unwrap()), "{error}");
        assert!(path.is_dir());
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn single_legacy_orphan_blocks_open_and_keeps_bundle_and_dir() {
    let dir = unique_dir("legacy");
    let tdb_path = dir.join("run.tdb");
    let saved = save_one_span_bundle(&tdb_path);
    // Older native writers unpacked straight into `.work.<pid>.<seq>`, so such a
    // directory can hold a partial unpack as well as unsaved writes.
    let legacy = dir.join(".run.tdb.work.123.0");
    fs::create_dir(&legacy).unwrap();
    fs::write(legacy.join("junk"), b"partial unpack or unsaved writes").unwrap();

    let c_path = CString::new(tdb_path.to_str().unwrap()).unwrap();
    for attempt in 0..2 {
        let h = unsafe { trajectdb_open(c_path.as_ptr()) };
        let err = last_err_string();
        assert!(
            h.is_null(),
            "attempt {attempt}: a legacy workspace must never be packed or discarded implicitly"
        );
        assert!(err.contains("unverified .tdb workspace"), "attempt {attempt}: {err}");
        assert!(
            err.contains(legacy.to_str().unwrap()),
            "attempt {attempt}: the error must name the directory: {err}"
        );
        assert_eq!(
            fs::read(&tdb_path).unwrap(),
            saved,
            "attempt {attempt}: the bundle must stay byte-identical"
        );
        assert_eq!(
            fs::read(legacy.join("junk")).unwrap(),
            b"partial unpack or unsaved writes",
            "attempt {attempt}: the legacy workspace must be kept as is"
        );
    }

    // After the operator moves it out of the recovery namespace, the saved bundle opens.
    let moved = dir.join("inspect-legacy-workspace");
    fs::rename(&legacy, &moved).unwrap();
    // An empty legacy workspace beside an existing bundle has nothing to recover.
    let empty = dir.join(".run.tdb.work.456.0");
    fs::create_dir(&empty).unwrap();
    let h = unsafe { trajectdb_open(c_path.as_ptr()) };
    assert!(!h.is_null(), "reopen failed: {}", last_err_string());
    assert!(
        fs::symlink_metadata(&empty).is_err(),
        "an empty legacy workspace beside the bundle must be removed"
    );
    assert_eq!(query_span_count(h), 1, "the saved span must survive");
    assert_eq!(unsafe { trajectdb_close(h) }, 0, "close failed: {}", last_err_string());
    assert!(moved.join("junk").is_file(), "the moved workspace must be left alone");
    assert_eq!(count_work_dirs(&dir, "run"), 0);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn stale_private_staging_dirs_are_removed_and_bundle_is_kept() {
    let dir = unique_dir("staging");
    let tdb_path = dir.join("stg.tdb");
    let saved = save_one_span_bundle(&tdb_path);
    // The disk state of a kill during an unpack (or during retire's recursive
    // delete): a private staging directory with a partial tree.
    let staging = dir.join(".stg.tdb.tmp.session-v1.0123456789abcdef");
    fs::create_dir_all(staging.join("segments")).unwrap();
    fs::write(staging.join("segments").join("partial.tseg"), b"truncated").unwrap();
    // This release never creates a staging name without a 16-hex-digit id.
    let foreign = dir.join(".stg.tdb.tmp.session-v1.not-a-hex-id");
    fs::create_dir(&foreign).unwrap();

    let c_path = CString::new(tdb_path.to_str().unwrap()).unwrap();
    let h = unsafe { trajectdb_open(c_path.as_ptr()) };
    assert!(
        !h.is_null(),
        "a stale staging directory must not block open: {}",
        last_err_string()
    );
    assert!(
        fs::symlink_metadata(&staging).is_err(),
        "the stale staging directory must be removed"
    );
    assert!(foreign.is_dir(), "a directory with a foreign name must be left alone");
    assert_eq!(
        fs::read(&tdb_path).unwrap(),
        saved,
        "opening must not repack the bundle"
    );
    assert_eq!(query_span_count(h), 1, "the saved span must survive");
    assert_eq!(unsafe { trajectdb_close(h) }, 0, "close failed: {}", last_err_string());
    assert_eq!(count_work_dirs(&dir, "stg"), 0);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sigkill_after_pack_before_retire_recovers_exact_count() {
    let dir = unique_dir("packed");
    let tdb_path = dir.join("p.tdb");
    let exe = std::env::current_exe().unwrap();

    let exact = match module_path!().split_once("::") {
        Some((_, mod_path)) => format!("{mod_path}::lock_recovery_child_helper"),
        None => "lock_recovery_child_helper".to_string(),
    };
    let mut child = Command::new(&exe)
        .args(["--exact", &exact, "--nocapture"])
        .env("TRA76_CHILD_MODE", "ingest_save_and_sigkill")
        .env("TRA76_TDB_PATH", &tdb_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn child");

    let reader = BufReader::new(child.stdout.take().unwrap());
    let mut saw_saved = false;
    for line in reader.lines().map_while(Result::ok) {
        if line.trim() == "SAVED:1" {
            saw_saved = true;
        }
    }
    let status = child.wait().unwrap();
    assert!(saw_saved, "child must have reported SAVED:1 before SIGKILL");
    assert_eq!(status.signal(), Some(SIGKILL));
    assert!(tdb_path.is_file(), "save must publish the bundle before the kill");
    assert_eq!(
        count_work_dirs(&dir, "p"),
        1,
        "the killed child's packed workspace must still be on disk"
    );

    let c_path = CString::new(tdb_path.to_str().unwrap()).unwrap();
    let h = unsafe { trajectdb_open(c_path.as_ptr()) };
    assert!(
        !h.is_null(),
        "TRA-76: reopen after a kill between pack and retire failed: {}",
        last_err_string()
    );
    assert_eq!(
        query_span_count(h),
        1,
        "TRA-76: recovering an already packed workspace must neither lose nor duplicate rows"
    );
    assert_eq!(unsafe { trajectdb_close(h) }, 0, "close failed: {}", last_err_string());
    assert_eq!(
        count_work_dirs(&dir, "p"),
        0,
        "TRA-76: no workspace may remain after close"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn symlinked_lock_sidecar_is_refused_without_creating_the_target() {
    let dir = unique_dir("symlink");
    let tdb_path = dir.join("sym.tdb");
    let target = dir.join("symlink-target");
    std::os::unix::fs::symlink(&target, dir.join(".sym.tdb.lock")).unwrap();

    let c_path = CString::new(tdb_path.to_str().unwrap()).unwrap();
    let h = unsafe { trajectdb_open(c_path.as_ptr()) };
    let err = last_err_string();
    assert!(h.is_null(), "TRA-76: a symlinked lock sidecar must be refused");
    assert!(
        !err.contains("already locked"),
        "TRA-76: a symlinked sidecar is not lock contention, got: {err}"
    );
    assert!(
        fs::symlink_metadata(&target).is_err(),
        "TRA-76: opening must not create a file at the symlink target"
    );
    assert!(
        fs::symlink_metadata(&tdb_path).is_err(),
        "TRA-76: a refused open must not create the bundle"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn lock_sidecar_directory_error_is_not_misreported_as_already_locked() {
    let dir = unique_dir("sidecar_dir");
    let tdb_path = dir.join("dirlock.tdb");
    // Opening a directory for writing fails with EISDIR, even for root.
    let sidecar = dir.join(".dirlock.tdb.lock");
    fs::create_dir(&sidecar).unwrap();

    let c_path = CString::new(tdb_path.to_str().unwrap()).unwrap();
    let h = unsafe { trajectdb_open(c_path.as_ptr()) };
    let err = last_err_string();
    assert!(h.is_null(), "TRA-76: open must fail when the sidecar path is a directory");
    assert!(
        !err.contains("already locked"),
        "TRA-76: a non-contention error must not be misreported as 'already locked', got: {err}"
    );
    assert!(
        err.starts_with("I/O error"),
        "TRA-76: the I/O error must be returned as is, got: {err}"
    );
    assert!(sidecar.is_dir(), "TRA-76: the sidecar path must be left in place");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn bare_and_dot_slash_relative_paths_share_same_lock() {
    let dir = unique_dir("relpath");
    let exe = std::env::current_exe().unwrap();

    // Child holds lock on bare relative filename "a.tdb" with cwd = dir.
    let exact = match module_path!().split_once("::") {
        Some((_, mod_path)) => format!("{mod_path}::lock_recovery_child_helper"),
        None => "lock_recovery_child_helper".to_string(),
    };
    let mut child = Command::new(&exe)
        .current_dir(&dir)
        .args(["--exact", &exact, "--nocapture"])
        .env("TRA76_CHILD_MODE", "hold_lock_and_test_inproc")
        .env("TRA76_TDB_PATH", "a.tdb")
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn child");

    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    let mut locked = false;
    while reader.read_line(&mut line).unwrap() > 0 {
        if line.trim() == "LOCKED_OK" {
            locked = true;
            break;
        }
        line.clear();
    }
    assert!(locked, "child must hold lock on bare relative path");

    // Parent opens via absolute path to the exact same file: must collide on lock!
    let abs_path = dir.join("a.tdb");
    let c_abs = CString::new(abs_path.to_str().unwrap()).unwrap();
    let h_parent = unsafe { trajectdb_open(c_abs.as_ptr()) };
    let err = last_err_string();
    let _ = child.kill();
    let _ = child.wait();
    assert!(
        h_parent.is_null(),
        "opening absolute path while child holds bare-relative 'a.tdb' must fail"
    );
    assert!(
        err.contains("already locked"),
        "expected 'already locked', got: {err}"
    );
    let _ = fs::remove_dir_all(&dir);
}

/// A workspace that an older native release left after a crash is refused by every open.
/// `trajectdb embedded-recover --inspect` reports it without changing anything, and `--adopt`
/// packs it into the bundle after verifying it, so the saved span and the crashed writer's
/// unsaved span are both kept and the workspace is renamed out of the recovery namespace.
#[test]
fn embedded_recover_adopts_crashed_legacy_workspace() {
    let dir = unique_dir("adopt");
    let tdb_path = dir.join("legacy.tdb");
    let saved = save_one_span_bundle(&tdb_path);
    let exe = std::env::current_exe().unwrap();
    let exact = match module_path!().split_once("::") {
        Some((_, mod_path)) => format!("{mod_path}::lock_recovery_child_helper"),
        None => "lock_recovery_child_helper".to_string(),
    };
    let mut child = Command::new(&exe)
        .args(["--exact", &exact, "--nocapture"])
        .env("TRA76_CHILD_MODE", "legacy_writer_and_sigkill")
        .env("TRA76_TDB_PATH", &tdb_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn child");
    let reader = BufReader::new(child.stdout.take().unwrap());
    let mut legacy = None;
    for line in reader.lines().map_while(Result::ok) {
        if let Some(path) = line.trim().strip_prefix("LEGACY:") {
            legacy = Some(PathBuf::from(path));
        }
    }
    assert_eq!(child.wait().unwrap().signal(), Some(SIGKILL));
    let legacy = legacy.expect("child must report its workspace before SIGKILL");
    assert!(legacy.is_dir());

    let c_path = CString::new(tdb_path.to_str().unwrap()).unwrap();
    let h = unsafe { trajectdb_open(c_path.as_ptr()) };
    assert!(h.is_null(), "an open must never adopt a legacy workspace");
    let err = last_err_string();
    assert!(err.contains("unverified .tdb workspace"), "{err}");
    assert!(
        err.contains("trajectdb embedded-recover") && err.contains("--inspect"),
        "the refusal must point to the recovery command: {err}"
    );
    assert_eq!(fs::read(&tdb_path).unwrap(), saved);

    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let inspect = Command::new(bin)
        .args(["embedded-recover", tdb_path.to_str().unwrap(), "--inspect"])
        .output()
        .unwrap();
    let report = String::from_utf8_lossy(&inspect.stdout).into_owned();
    assert!(
        inspect.status.success(),
        "inspect failed: {}",
        String::from_utf8_lossy(&inspect.stderr)
    );
    assert!(report.contains(legacy.to_str().unwrap()), "{report}");
    assert!(report.contains("(not running)"), "{report}");
    assert!(report.contains("content check for --adopt: passed"), "{report}");
    assert_eq!(fs::read(&tdb_path).unwrap(), saved, "inspect must not change the bundle");
    assert!(legacy.is_dir(), "inspect must not move the workspace");

    let adopt = Command::new(bin)
        .args([
            "embedded-recover",
            tdb_path.to_str().unwrap(),
            "--adopt",
            legacy.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        adopt.status.success(),
        "adopt failed: {}",
        String::from_utf8_lossy(&adopt.stderr)
    );
    assert!(!legacy.exists(), "the adopted workspace must leave the recovery namespace");
    let kept = fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.starts_with(".legacy.tdb.recovered-legacy."))
        })
        .count();
    assert_eq!(kept, 1, "the adopted workspace must be kept for the operator");

    let h = unsafe { trajectdb_open(c_path.as_ptr()) };
    assert!(!h.is_null(), "reopen after adopt failed: {}", last_err_string());
    assert_eq!(
        query_span_count(h),
        2,
        "the saved span and the crashed writer's unsaved span must both be kept"
    );
    assert_eq!(unsafe { trajectdb_close(h) }, 0, "close failed: {}", last_err_string());
    assert_eq!(count_work_dirs(&dir, "legacy"), 0);

    let _ = fs::remove_dir_all(&dir);
}

/// `--discard` moves a refused workspace out of the recovery namespace without deleting it, and
/// the saved bundle opens again.
#[test]
fn embedded_recover_discard_sets_workspace_aside() {
    let dir = unique_dir("discard");
    let tdb_path = dir.join("aside.tdb");
    let saved = save_one_span_bundle(&tdb_path);
    let legacy = dir.join(".aside.tdb.work.4294967295.0");
    fs::create_dir(&legacy).unwrap();
    fs::write(legacy.join("junk"), b"partial unpack or unsaved writes").unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_trajectdb"))
        .args([
            "embedded-recover",
            tdb_path.to_str().unwrap(),
            "--discard",
            legacy.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "discard failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!legacy.exists());
    let aside: Vec<PathBuf> = fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.starts_with(".aside.tdb.discarded."))
        })
        .map(|e| e.path())
        .collect();
    assert_eq!(aside.len(), 1, "the workspace must be kept: {aside:?}");
    assert_eq!(
        fs::read(aside[0].join("junk")).unwrap(),
        b"partial unpack or unsaved writes"
    );
    assert_eq!(fs::read(&tdb_path).unwrap(), saved, "discard must not change the bundle");

    let c_path = CString::new(tdb_path.to_str().unwrap()).unwrap();
    let h = unsafe { trajectdb_open(c_path.as_ptr()) };
    assert!(!h.is_null(), "reopen after discard failed: {}", last_err_string());
    assert_eq!(query_span_count(h), 1, "the saved span must survive");
    assert_eq!(unsafe { trajectdb_close(h) }, 0, "close failed: {}", last_err_string());

    let _ = fs::remove_dir_all(&dir);
}
