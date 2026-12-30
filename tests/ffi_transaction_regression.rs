//! Span ingest through the embedded C ABI while a SQL transaction is open.

use std::ffi::{CStr, CString};
use std::os::raw::c_char;

use trajectdb::ffi::{
    TrajectDbHandle, trajectdb_close, trajectdb_free_string, trajectdb_ingest_spans_json,
    trajectdb_last_error, trajectdb_open, trajectdb_query_json,
};

fn last_error() -> String {
    let e = trajectdb_last_error();
    if e.is_null() {
        return String::new();
    }
    // SAFETY: a non-null result is a NUL-terminated thread-local string.
    unsafe { CStr::from_ptr(e) }.to_string_lossy().into_owned()
}

fn take(ptr: *mut c_char) -> Result<String, String> {
    if ptr.is_null() {
        return Err(last_error());
    }
    // SAFETY: `ptr` is a non-null NUL-terminated string returned by the library.
    let s = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_string();
    // SAFETY: `ptr` came from the library and is freed once.
    unsafe { trajectdb_free_string(ptr) };
    Ok(s)
}

struct Db(*mut TrajectDbHandle);

impl Db {
    fn memory() -> Self {
        // SAFETY: the path is a valid C string.
        let h = unsafe { trajectdb_open(c":memory:".as_ptr()) };
        assert!(!h.is_null(), "{}", last_error());
        Self(h)
    }

    fn sql(&self, sql: &str) -> String {
        let c = CString::new(sql).unwrap();
        // SAFETY: the handle is live and `c` is a valid C string.
        take(unsafe { trajectdb_query_json(self.0, c.as_ptr()) })
            .unwrap_or_else(|e| panic!("{sql}: {e}"))
    }

    fn ingest(&self, spans: &str) -> Result<String, String> {
        let c = CString::new(spans).unwrap();
        // SAFETY: the handle is live and `c` is a valid C string.
        take(unsafe { trajectdb_ingest_spans_json(self.0, c.as_ptr()) })
    }
}

impl Drop for Db {
    fn drop(&mut self) {
        // SAFETY: the handle is live and closed once.
        unsafe { trajectdb_close(self.0) };
    }
}

const SPAN: &str = r#"[{"trace_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","name":"x"}]"#;

#[test]
fn ffi_span_ingest_is_refused_inside_a_transaction() {
    let db = Db::memory();
    db.sql("BEGIN");
    let err = db.ingest(SPAN).expect_err("refused inside a transaction");
    assert!(err.contains("0A000"), "{err}");
    db.sql("ROLLBACK");
    let count = "SELECT count(*) AS n FROM spans";
    assert!(db.sql(count).contains(r#""rows":[{"n":0}]"#));
    assert_eq!(db.ingest(SPAN).unwrap(), r#"{"ingested":1}"#);
    assert!(db.sql(count).contains(r#""rows":[{"n":1}]"#));
}

#[test]
fn ffi_sql_insert_still_commits_after_a_refused_ingest() {
    let db = Db::memory();
    db.sql("BEGIN");
    db.sql("INSERT INTO spans (trace_id, name) VALUES ('bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 'sql')");
    assert!(db.ingest(SPAN).is_err());
    db.sql("COMMIT");
    let reply = db.sql("SELECT name FROM spans");
    assert!(reply.contains(r#""rows":[{"name":"sql"}]"#), "{reply}");
}
