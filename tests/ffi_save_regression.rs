//! Saves of an embedded single-file database while another thread writes to it.

use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use trajectdb::ffi::{
    TrajectDbHandle, trajectdb_close, trajectdb_free_string, trajectdb_ingest_spans_json,
    trajectdb_last_error, trajectdb_open, trajectdb_query_json, trajectdb_save,
};

fn last_error() -> String {
    let e = trajectdb_last_error();
    if e.is_null() {
        return String::new();
    }
    // SAFETY: a non-null result is a NUL-terminated thread-local string.
    unsafe { CStr::from_ptr(e) }.to_string_lossy().into_owned()
}

fn take(ptr: *mut c_char) -> String {
    assert!(!ptr.is_null(), "{}", last_error());
    // SAFETY: `ptr` is a non-null NUL-terminated string returned by the library.
    let s = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_string();
    // SAFETY: `ptr` came from the library and is freed once.
    unsafe { trajectdb_free_string(ptr) };
    s
}

/// Text that does not compress to almost nothing, so that a pack takes a while.
fn varied_text(seed: u64, len: usize) -> String {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            char::from(b'a' + (x % 26) as u8)
        })
        .collect()
}

fn span(n: u64, text_len: usize) -> String {
    format!(
        r#"{{"trace_id":"{:032x}","name":"s{n}","output_text":"{}"}}"#,
        n + 1,
        varied_text(n + 1, text_len)
    )
}

#[test]
fn saves_succeed_under_steady_ingest() {
    let dir = std::env::temp_dir().join(format!(
        "tdb_ffi_steady_save_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = CString::new(dir.join("a.tdb").to_str().unwrap()).unwrap();
    // SAFETY: `path` is a valid NUL-terminated string.
    let h = unsafe { trajectdb_open(path.as_ptr()) };
    assert!(!h.is_null(), "{}", last_error());

    let batch: Vec<String> = (0..2_000).map(|n| span(n, 4096)).collect();
    let batch = CString::new(format!("[{}]", batch.join(","))).unwrap();
    // SAFETY: `h` is live and `batch` is a valid C string.
    take(unsafe { trajectdb_ingest_spans_json(h, batch.as_ptr()) });

    let stop = AtomicBool::new(false);
    let acknowledged = AtomicUsize::new(2_000);
    let addr = h as usize;
    let failures = std::thread::scope(|s| {
        s.spawn(|| {
            let mut n = 2_000;
            while !stop.load(Ordering::SeqCst) {
                let one = CString::new(span(n, 256)).unwrap();
                // SAFETY: the handle stays open until the scope ends.
                take(unsafe {
                    trajectdb_ingest_spans_json(addr as *mut TrajectDbHandle, one.as_ptr())
                });
                acknowledged.fetch_add(1, Ordering::SeqCst);
                n += 1;
            }
        });
        let saver = s.spawn(|| {
            let mut failures = Vec::new();
            for _ in 0..20 {
                // SAFETY: the handle stays open until the scope ends.
                if unsafe { trajectdb_save(addr as *mut TrajectDbHandle) } != 0 {
                    failures.push(last_error());
                }
                // Let some ingests run between two saves.
                let before = acknowledged.load(Ordering::SeqCst);
                let deadline = Instant::now() + Duration::from_secs(5);
                while acknowledged.load(Ordering::SeqCst) < before + 3 && Instant::now() < deadline {
                    std::thread::yield_now();
                }
            }
            failures
        });
        let failures = saver.join();
        stop.store(true, Ordering::SeqCst);
        failures.unwrap()
    });
    assert!(failures.is_empty(), "{failures:?}");
    // SAFETY: `h` is live and closed once.
    assert_eq!(unsafe { trajectdb_close(h) }, 0, "{}", last_error());

    // SAFETY: `path` is a valid NUL-terminated string.
    let h = unsafe { trajectdb_open(path.as_ptr()) };
    assert!(!h.is_null(), "{}", last_error());
    let sql = CString::new("SELECT COUNT(*) AS n FROM spans").unwrap();
    // SAFETY: `h` is live and `sql` is a valid C string.
    let reply = take(unsafe { trajectdb_query_json(h, sql.as_ptr()) });
    let want = format!(r#""rows":[{{"n":{}}}]"#, acknowledged.load(Ordering::SeqCst));
    assert!(reply.contains(&want), "{want} not in {reply}");
    // SAFETY: `h` is live and closed once.
    unsafe { trajectdb_close(h) };
    let _ = std::fs::remove_dir_all(&dir);
}
