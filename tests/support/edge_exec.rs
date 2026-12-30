//! Run one JSON operation through the edge C ABI.

use std::ffi::CStr;

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::edge_abi::{
    TrajectEdgeHandle, traject_edge_exec_json, traject_edge_free_str, traject_edge_last_error,
};

/// Returns the parsed reply, or the text of `traject_edge_last_error`. `h` must be a live handle.
pub fn exec(h: *mut TrajectEdgeHandle, req: &str) -> Result<JsonValue, String> {
    // SAFETY: the caller passes a live handle, and `req` is readable for its length.
    let ptr = unsafe { traject_edge_exec_json(h, req.as_ptr().cast(), req.len()) };
    if ptr.is_null() {
        let e = traject_edge_last_error();
        assert!(!e.is_null(), "a failed call must set the last error");
        // SAFETY: `e` is a non-null NUL-terminated thread-local string.
        return Err(unsafe { CStr::from_ptr(e) }.to_string_lossy().into_owned());
    }
    // SAFETY: `ptr` is a non-null NUL-terminated string returned by the library.
    let reply = json::parse(unsafe { CStr::from_ptr(ptr) }.to_str().unwrap()).unwrap();
    // SAFETY: `ptr` came from the library and is freed once.
    unsafe { traject_edge_free_str(ptr) };
    Ok(reply)
}
