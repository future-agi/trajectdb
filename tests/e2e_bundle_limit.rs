//! Sparse-file preflight, including per-entry framing, without a multi-GiB allocation.
use std::ffi::{CStr, CString};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use trajectdb::ffi::{
    TrajectDbHandle, trajectdb_close, trajectdb_free_string, trajectdb_ingest_spans_json,
    trajectdb_last_error, trajectdb_open, trajectdb_query_json, trajectdb_save,
};
use trajectdb::{SpanId, pack_dir_to_tdb, unpack_tdb_to_dir};

#[test]
fn oversized_archive_preserves_previous_bundle_and_reports_framing() -> trajectdb::Result<()> {
    let root = std::env::temp_dir().join(format!("tra303-{}", SpanId::new_random().to_hex()));
    let src = root.join("src");
    let file = root.join("db.tdb");
    fs::create_dir_all(&src)?;
    fs::write(src.join("good"), b"ok")?;
    let stats = pack_dir_to_tdb(&src, &file)?;
    let before = fs::read(&file)?;
    let header = u64::from_le_bytes(before[16..24].try_into().unwrap());
    assert_eq!(header, 2 + 4 + 10);
    assert_eq!(stats.raw_bytes, header);
    let limit = 16u64 << 30;
    // Exact contents alone fit. Both paths and both headers push the total over the cap.
    fs::File::create(src.join("filler"))?.set_len(limit - 2)?;
    let failed = Command::new(env!("CARGO_BIN_EXE_trajectdb"))
        .arg("pack")
        .arg(&src)
        .arg(&file)
        .output()?;
    assert_eq!(failed.status.code(), Some(1));
    let msg = String::from_utf8_lossy(&failed.stderr);
    assert!(
        msg.contains("16 GiB") && msg.contains(&(limit + 30).to_string()),
        "{msg}"
    );
    assert_eq!(fs::read(&file)?, before);
    // One stable lock inode stays beside the bundle. No temporary archive may survive.
    assert!(root.join(".db.tdb.lock").is_file());
    assert_eq!(fs::read_dir(&root)?.count(), 3);
    let out = root.join("unpacked");
    let restored = unpack_tdb_to_dir(&file, &out)?;
    assert_eq!(restored.raw_bytes, stats.raw_bytes);
    assert_eq!(fs::read(out.join("good"))?, b"ok");
    fs::remove_dir_all(root)?;
    Ok(())
}

fn ffi_error() -> String {
    // SAFETY: NULL or this thread's last-error C string, valid until the next C-ABI call.
    unsafe {
        let p = trajectdb_last_error();
        if p.is_null() {
            String::new()
        } else {
            CStr::from_ptr(p).to_string_lossy().into_owned()
        }
    }
}

fn ffi_open(path: &CString) -> *mut TrajectDbHandle {
    // SAFETY: `path` is a NUL-terminated UTF-8 C string.
    let h = unsafe { trajectdb_open(path.as_ptr()) };
    assert!(!h.is_null(), "open failed: {}", ffi_error());
    h
}

fn ffi_ingest(h: *mut TrajectDbHandle, n: u64) {
    let payload = CString::new(format!(
        r#"[{{"trace_id":"{n:032x}","span_id":"{n:016x}","name":"tra303-{n}"}}]"#
    ))
    .unwrap();
    // SAFETY: `h` is a live handle and `payload` a NUL-terminated C string.
    unsafe {
        let res = trajectdb_ingest_spans_json(h, payload.as_ptr());
        assert!(!res.is_null(), "ingest failed: {}", ffi_error());
        trajectdb_free_string(res);
    }
}

fn ffi_span_count(h: *mut TrajectDbHandle) -> u64 {
    let sql = CString::new("SELECT COUNT(*) AS n FROM spans").unwrap();
    // SAFETY: `h` is a live handle and `sql` a NUL-terminated C string.
    let json = unsafe {
        let res = trajectdb_query_json(h, sql.as_ptr());
        assert!(!res.is_null(), "query failed: {}", ffi_error());
        let s = CStr::from_ptr(res).to_string_lossy().into_owned();
        trajectdb_free_string(res);
        s
    };
    let at = json.find("\"n\":").unwrap_or_else(|| panic!("unexpected query json: {json}"));
    let digits: String = json[at + 4..].chars().take_while(char::is_ascii_digit).collect();
    digits.parse().unwrap_or_else(|e| panic!("count in {json}: {e}"))
}

// Embedded C ABI, which the Python SDK uses: save and close over the limit report it, keep the
// previous bundle and the work dir, and the next open recovers every acknowledged span.
#[test]
fn embedded_save_and_close_over_limit_keep_bundle_and_work_dir() {
    let root = std::env::temp_dir().join(format!("tra303-ffi-{}", SpanId::new_random().to_hex()));
    fs::create_dir_all(&root).unwrap();
    let target = CString::new(root.join("agent.tdb").to_str().unwrap()).unwrap();
    let bundle = root.join("agent.tdb");

    let seed = ffi_open(&target);
    ffi_ingest(seed, 1);
    // SAFETY: `seed` came from trajectdb_open and is closed once.
    assert_eq!(unsafe { trajectdb_close(seed) }, 0, "{}", ffi_error());
    let clean = fs::read(&bundle).unwrap();

    let db = ffi_open(&target);
    assert_eq!(ffi_span_count(db), 1);
    ffi_ingest(db, 2);
    let mut work_dirs: Vec<PathBuf> = fs::read_dir(&root)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(".agent.tdb.work."))
        })
        .collect();
    assert_eq!(work_dirs.len(), 1, "{work_dirs:?}");
    let work = work_dirs.pop().unwrap();
    let filler = work.join("filler.bin");
    // Sparse: 16.5 GiB of length, no data blocks.
    fs::File::create(&filler).unwrap().set_len(33_u64 << 29).unwrap();

    // SAFETY: `db` is a live handle.
    assert_eq!(unsafe { trajectdb_save(db) }, -1, "save over the limit must fail");
    let save_err = ffi_error();
    assert!(save_err.contains("16 GiB"), "{save_err}");
    assert_eq!(fs::read(&bundle).unwrap(), clean, "a failed save must keep the bundle");

    // SAFETY: `db` is a live handle; close frees it even when it reports an error.
    assert_eq!(unsafe { trajectdb_close(db) }, -1, "close over the limit must fail");
    let close_err = ffi_error();
    assert!(
        close_err.contains("16 GiB") && close_err.contains(work.to_str().unwrap()),
        "close must name the limit and the kept work dir: {close_err}"
    );
    assert_eq!(fs::read(&bundle).unwrap(), clean, "a failed close must keep the bundle");
    assert!(filler.is_file(), "a failed close must keep the work dir");

    fs::remove_file(&filler).unwrap();
    for _ in 0..2 {
        // The first open recovers the kept work dir; the second reads the bundle it packed.
        let reopened = ffi_open(&target);
        assert_eq!(ffi_span_count(reopened), 2);
        // SAFETY: `reopened` came from trajectdb_open and is closed once.
        assert_eq!(unsafe { trajectdb_close(reopened) }, 0, "{}", ffi_error());
    }
    assert!(!work.exists(), "the recovered work dir must be retired");
    fs::remove_dir_all(root).unwrap();
}
