//! Panic-Safe Zero-Dependency C-ABI & Direct WebAssembly Exports for `TrajectEdgeDb`.
//!
//! Uses `traject_edge_*` symbol prefix so it NEVER collides with the full-engine `trajectdb_*`
//! symbols in `src/ffi.rs` when compiled with `--features full`.
//!
//! Works identically across:
//! - iOS (`libtrajectdb.a` staticlib via Swift C-interop)
//! - Android (`libtrajectdb.so` via JNA/JNI Kotlin)
//! - Raspberry Pi / Jetson / ROS2 (`libtrajectdb.so` / `libtrajectdb.a` via C/C++)
//! - Browsers / Cloudflare Workers / Node / Bun / Deno (`trajectdb.wasm` direct linear memory ABI)

use std::alloc::{self, Layout};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashSet};
use std::ffi::CString;
use std::os::raw::c_char;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;
use std::sync::Mutex;

use crate::codec::base64::{base64_decode, base64_encode};
use crate::codec::json::{self, JsonValue};
use crate::crypto::xchacha20;
use crate::edge::{
    parse_hash32, parse_span_from_json, EdgeDedupStats, EdgeDistanceMetric, EdgeKvCacheStats,
    EdgeSearchHit, EdgeSpanMeta, EdgeStats, EdgeSyncDelta, TrajectEdgeDb, MAX_EDGE_SNAPSHOT_BYTES,
};
#[cfg(not(target_arch = "wasm32"))]
use crate::edge::DEFAULT_WAL_CHECKPOINT_THRESHOLD_BYTES;
use crate::error::{DbError, Result};

/// Minimum alignment for buffers returned by `traject_edge_alloc` / `traject_edge_save_bytes`.
/// Guarantees `align_of::<usize>()` so WASM/C callers can pass `traject_edge_alloc(ptr_size)`
/// directly as `out_len: *mut usize` without misaligned-pointer UB.
const EDGE_ALLOC_ALIGN: usize = std::mem::align_of::<usize>();

static EDGE_VERSION_CSTR: &[u8] = concat!(env!("CARGO_PKG_VERSION"), "-edge\0").as_bytes();

thread_local! {
    static EDGE_LAST_ERROR: RefCell<Option<CString>> = const { RefCell::new(None) };
}

/// Opaque thread-safe handle to an in-process `TrajectEdgeDb` instance.
pub struct TrajectEdgeHandle {
    inner: Mutex<TrajectEdgeDb>,
}

fn set_last_error(msg: impl AsRef<str>) {
    let clean = msg.as_ref().replace('\0', " ");
    let _ = EDGE_LAST_ERROR.try_with(|slot| {
        if let Ok(mut guard) = slot.try_borrow_mut() {
            *guard = CString::new(clean).ok();
        }
    });
}

fn clear_last_error() {
    let _ = EDGE_LAST_ERROR.try_with(|slot| {
        if let Ok(mut guard) = slot.try_borrow_mut() {
            *guard = None;
        }
    });
}

fn validate_ffi_byte_slice(ptr: *const u8, len: usize, max_len: usize) -> Result<()> {
    if len == 0 {
        return Ok(());
    }
    if ptr.is_null() {
        return Err(DbError::InvalidArgument("input byte pointer is null".into()));
    }
    if len > isize::MAX as usize || len > max_len {
        return Err(DbError::PayloadTooLarge(format!(
            "input length {len} exceeds FFI safety limit {max_len}"
        )));
    }
    if (ptr as usize).checked_add(len).is_none() {
        return Err(DbError::InvalidArgument(
            "input pointer + length overflows address space".into(),
        ));
    }
    Ok(())
}

fn string_to_c_ptr(s: String) -> *mut c_char {
    let clean = if s.contains('\0') {
        s.replace('\0', " ")
    } else {
        s
    };
    match CString::new(clean) {
        Ok(cs) => cs.into_raw(),
        Err(e) => {
            set_last_error(format!("CString allocation failed: {e}"));
            ptr::null_mut()
        }
    }
}

fn alloc_raw(len: usize) -> *mut u8 {
    if len == 0 {
        return ptr::null_mut();
    }
    match Layout::from_size_align(len, EDGE_ALLOC_ALIGN) {
        Ok(layout) => {
            // SAFETY: layout has non-zero size and power-of-two alignment `EDGE_ALLOC_ALIGN`.
            unsafe { alloc::alloc(layout) }
        }
        Err(_) => ptr::null_mut(),
    }
}

fn dealloc_raw(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    if let Ok(layout) = Layout::from_size_align(len, EDGE_ALLOC_ALIGN) {
        // SAFETY: pointer was allocated with `alloc_raw(len)` using `EDGE_ALLOC_ALIGN`.
        unsafe { alloc::dealloc(ptr, layout) };
    }
}

/// Static NUL-terminated library version string (do NOT free).
#[unsafe(no_mangle)]
pub extern "C" fn traject_edge_version() -> *const c_char {
    EDGE_VERSION_CSTR.as_ptr() as *const c_char
}

/// Pointer/usize width in bytes (`4` on wasm32, `8` on 64-bit native).
#[unsafe(no_mangle)]
pub extern "C" fn traject_edge_ptr_size() -> usize {
    std::mem::size_of::<usize>()
}

/// Thread-local last error string, or NULL if no error (do NOT free).
#[unsafe(no_mangle)]
pub extern "C" fn traject_edge_last_error() -> *const c_char {
    EDGE_LAST_ERROR
        .try_with(|slot| match slot.try_borrow().ok().and_then(|g| g.as_ref().map(|c| c.as_ptr())) {
            Some(p) => p,
            None => ptr::null(),
        })
        .unwrap_or(ptr::null())
}

/// Allocate `len` bytes in linear/native memory (aligned to `align_of::<usize>()`).
#[unsafe(no_mangle)]
pub extern "C" fn traject_edge_alloc(len: usize) -> *mut u8 {
    catch_unwind(|| alloc_raw(len)).unwrap_or(ptr::null_mut())
}

/// Free a buffer previously allocated by `traject_edge_alloc`.
///
/// # Safety
/// `ptr` must be NULL or a pointer previously returned by `traject_edge_alloc(len)` that has not
/// yet been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn traject_edge_dealloc(ptr: *mut u8, len: usize) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        dealloc_raw(ptr, len);
    }));
}

/// Free a byte buffer returned by `traject_edge_save_bytes`.
///
/// # Safety
/// `ptr` must be NULL or a pointer previously returned by `traject_edge_save_bytes` with the
/// matching `len`, and must not have been freed already.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn traject_edge_free_bytes(ptr: *mut u8, len: usize) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        dealloc_raw(ptr, len);
    }));
}

/// Free a NUL-terminated UTF-8 string returned by `traject_edge_exec_json`.
///
/// # Safety
/// `ptr` must be NULL or a pointer previously returned by `traject_edge_exec_json` that has not
/// yet been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn traject_edge_free_str(ptr: *mut c_char) {
    if ptr.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `ptr` was returned by `CString::into_raw` from `traject_edge_exec_json`.
        unsafe {
            let _ = CString::from_raw(ptr);
        }
    }));
}

/// Open a new empty in-memory `TrajectEdgeDb`.
#[unsafe(no_mangle)]
pub extern "C" fn traject_edge_open() -> *mut TrajectEdgeHandle {
    clear_last_error();
    match catch_unwind(|| {
        Box::into_raw(Box::new(TrajectEdgeHandle {
            inner: Mutex::new(TrajectEdgeDb::new()),
        }))
    }) {
        Ok(h) => h,
        Err(_) => {
            set_last_error("panic in traject_edge_open");
            ptr::null_mut()
        }
    }
}

/// Open a `TrajectEdgeDb` from a serialized `.tedge` snapshot buffer.
///
/// # Safety
/// `ptr` must be valid for reads of `len` bytes for the duration of this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn traject_edge_open_bytes(
    ptr: *const u8,
    len: usize,
) -> *mut TrajectEdgeHandle {
    clear_last_error();
    if ptr.is_null() || len == 0 {
        set_last_error("snapshot byte buffer is null or empty");
        return ptr::null_mut();
    }
    if let Err(e) = validate_ffi_byte_slice(ptr, len, MAX_EDGE_SNAPSHOT_BYTES + 1024) {
        set_last_error(e.to_string());
        return ptr::null_mut();
    }
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<*mut TrajectEdgeHandle> {
        // SAFETY: caller guarantees `ptr` is valid for `len` bytes, and `validate_ffi_byte_slice`
        // confirmed `len <= isize::MAX` and `ptr + len` does not overflow.
        let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
        let db = TrajectEdgeDb::from_bytes(slice)?;
        Ok(Box::into_raw(Box::new(TrajectEdgeHandle {
            inner: Mutex::new(db),
        })))
    }));
    match res {
        Ok(Ok(handle)) => handle,
        Ok(Err(e)) => {
            set_last_error(e.to_string());
            ptr::null_mut()
        }
        Err(_) => {
            set_last_error("panic in traject_edge_open_bytes");
            ptr::null_mut()
        }
    }
}

/// Feed caller-supplied CSPRNG entropy (e.g. 32+ bytes from browser `crypto.getRandomValues`)
/// into the edge 192-bit nonce generator pool. Returns `0` on success, `-1` on error.
///
/// # Safety
/// `ptr` must be valid for reads of `len` bytes for the duration of this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn traject_edge_seed_entropy(ptr: *const u8, len: usize) -> i32 {
    clear_last_error();
    if ptr.is_null() || len < 16 {
        set_last_error("entropy pointer is null or shorter than 16 bytes");
        return -1;
    }
    if let Err(e) = validate_ffi_byte_slice(ptr, len, 64 * 1024) {
        set_last_error(e.to_string());
        return -1;
    }
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<()> {
        // SAFETY: caller guarantees `ptr` is valid for `len` bytes and bounds were validated.
        let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
        xchacha20::seed_edge_entropy(slice)
    }));
    match res {
        Ok(Ok(())) => 0,
        Ok(Err(e)) => {
            set_last_error(e.to_string());
            -1
        }
        Err(_) => {
            set_last_error("panic in traject_edge_seed_entropy");
            -1
        }
    }
}

/// Enable XChaCha20-Poly1305 encryption on `handle` using an exact 64-char hex 256-bit key.
/// Temporary key buffers are volatile-zeroized before returning. Returns `0` on success, `-1` on error.
///
/// # Safety
/// `handle` must be a valid handle returned by `traject_edge_open*`, and `key_hex_ptr` must be
/// readable for `key_hex_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn traject_edge_set_encryption_key_hex(
    handle: *mut TrajectEdgeHandle,
    key_hex_ptr: *const c_char,
    key_hex_len: usize,
) -> i32 {
    clear_last_error();
    if handle.is_null() || key_hex_ptr.is_null() || key_hex_len != 64 {
        set_last_error("handle/key_hex pointer is null or key_hex_len != 64");
        return -1;
    }
    if let Err(e) = validate_ffi_byte_slice(key_hex_ptr as *const u8, key_hex_len, 64) {
        set_last_error(e.to_string());
        return -1;
    }
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<()> {
        // SAFETY: validated non-null 64-byte slice.
        let hex_slice = unsafe { std::slice::from_raw_parts(key_hex_ptr as *const u8, key_hex_len) };
        let mut key = xchacha20::parse_key_hex_32(hex_slice)?;
        // SAFETY: `handle` is a valid non-null handle from `traject_edge_open*`.
        let h = unsafe { &*handle };
        let lock_res = h
            .inner
            .lock()
            .map_err(|_| DbError::LockPoisoned("edge handle mutex poisoned".into()));
        match lock_res {
            Ok(mut db) => {
                db.set_encryption_key(key);
                xchacha20::zeroize_bytes(&mut key);
                Ok(())
            }
            Err(e) => {
                xchacha20::zeroize_bytes(&mut key);
                Err(e)
            }
        }
    }));
    match res {
        Ok(Ok(())) => 0,
        Ok(Err(e)) => {
            set_last_error(e.to_string());
            -1
        }
        Err(_) => {
            set_last_error("panic in traject_edge_set_encryption_key_hex");
            -1
        }
    }
}

/// Derive a 256-bit XChaCha20-Poly1305 key via 100,000 rounds of salted BLAKE3 KDF and enable
/// encryption on `handle`. Returns `0` on success, `-1` on error.
///
/// # Safety
/// `handle` must be valid, `pass_ptr` readable for `pass_len` bytes, `salt_ptr` readable for `salt_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn traject_edge_set_encryption_passphrase(
    handle: *mut TrajectEdgeHandle,
    pass_ptr: *const c_char,
    pass_len: usize,
    salt_ptr: *const u8,
    salt_len: usize,
) -> i32 {
    clear_last_error();
    if handle.is_null() || pass_ptr.is_null() || pass_len == 0 || salt_ptr.is_null() || salt_len < 8
    {
        set_last_error("invalid handle, empty passphrase, or salt shorter than 8 bytes");
        return -1;
    }
    if let Err(e) = validate_ffi_byte_slice(pass_ptr as *const u8, pass_len, 64 * 1024) {
        set_last_error(e.to_string());
        return -1;
    }
    if let Err(e) = validate_ffi_byte_slice(salt_ptr, salt_len, 64 * 1024) {
        set_last_error(e.to_string());
        return -1;
    }
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<()> {
        // SAFETY: validated non-null byte slices.
        let pass_bytes = unsafe { std::slice::from_raw_parts(pass_ptr as *const u8, pass_len) };
        let salt_bytes = unsafe { std::slice::from_raw_parts(salt_ptr, salt_len) };
        let pass_str = std::str::from_utf8(pass_bytes)
            .map_err(|e| DbError::InvalidArgument(format!("passphrase is not valid UTF-8: {e}")))?;
        // SAFETY: `handle` is a valid non-null handle from `traject_edge_open*`.
        let h = unsafe { &*handle };
        let mut db = h
            .inner
            .lock()
            .map_err(|_| DbError::LockPoisoned("edge handle mutex poisoned".into()))?;
        db.set_encryption_passphrase(pass_str, salt_bytes)
    }));
    match res {
        Ok(Ok(())) => 0,
        Ok(Err(e)) => {
            set_last_error(e.to_string());
            -1
        }
        Err(_) => {
            set_last_error("panic in traject_edge_set_encryption_passphrase");
            -1
        }
    }
}

/// Query whether XChaCha20-Poly1305 encryption is active on `handle`.
/// Returns `1` if encrypted, `0` if plaintext, or `-1` on invalid handle / error.
///
/// # Safety
/// `handle` must be a valid handle returned by `traject_edge_open*` (or NULL).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn traject_edge_is_encrypted(handle: *mut TrajectEdgeHandle) -> i32 {
    clear_last_error();
    if handle.is_null() {
        set_last_error("handle pointer is null");
        return -1;
    }
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<i32> {
        // SAFETY: `handle` is valid and non-null.
        let h = unsafe { &*handle };
        let db = h
            .inner
            .lock()
            .map_err(|_| DbError::LockPoisoned("edge handle mutex poisoned".into()))?;
        Ok(i32::from(db.is_encrypted()))
    }));
    match res {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => {
            set_last_error(e.to_string());
            -1
        }
        Err(_) => {
            set_last_error("panic in traject_edge_is_encrypted");
            -1
        }
    }
}

/// Open a `TrajectEdgeDb` from a serialized `.tedge` snapshot (`TEDE` v1 encrypted or `TEDG` plaintext)
/// using an optional 64-char hex 256-bit encryption key (`key_hex_ptr == NULL && key_hex_len == 0` for plaintext).
/// Fails closed on encrypted snapshots without a key, wrong keys, or tampered bytes.
///
/// # Safety
/// `bytes_ptr` must be valid for `bytes_len` bytes; if `key_hex_len > 0`, `key_hex_ptr` must be
/// valid for `key_hex_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn traject_edge_from_snapshot_with_key_hex(
    bytes_ptr: *const u8,
    bytes_len: usize,
    key_hex_ptr: *const c_char,
    key_hex_len: usize,
) -> *mut TrajectEdgeHandle {
    clear_last_error();
    if bytes_ptr.is_null() || bytes_len == 0 {
        set_last_error("snapshot byte buffer is null or empty");
        return ptr::null_mut();
    }
    if let Err(e) = validate_ffi_byte_slice(bytes_ptr, bytes_len, MAX_EDGE_SNAPSHOT_BYTES + 1024) {
        set_last_error(e.to_string());
        return ptr::null_mut();
    }
    let has_key = !(key_hex_ptr.is_null() && key_hex_len == 0);
    if has_key {
        if key_hex_ptr.is_null() || key_hex_len != 64 {
            set_last_error("encryption key hex must be exactly 64 hex characters");
            return ptr::null_mut();
        }
        if let Err(e) = validate_ffi_byte_slice(key_hex_ptr as *const u8, key_hex_len, 64) {
            set_last_error(e.to_string());
            return ptr::null_mut();
        }
    }
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<*mut TrajectEdgeHandle> {
        // SAFETY: validated non-null `bytes_ptr` for `bytes_len` bytes.
        let slice = unsafe { std::slice::from_raw_parts(bytes_ptr, bytes_len) };
        let mut key_opt = if has_key {
            // SAFETY: validated non-null 64-byte hex slice.
            let hex_slice =
                unsafe { std::slice::from_raw_parts(key_hex_ptr as *const u8, key_hex_len) };
            Some(xchacha20::parse_key_hex_32(hex_slice)?)
        } else {
            None
        };
        let db_res = TrajectEdgeDb::from_snapshot_bytes_with_key(slice, key_opt);
        if let Some(ref mut k) = key_opt {
            xchacha20::zeroize_bytes(k);
        }
        let db = db_res?;
        Ok(Box::into_raw(Box::new(TrajectEdgeHandle {
            inner: Mutex::new(db),
        })))
    }));
    match res {
        Ok(Ok(handle)) => handle,
        Ok(Err(e)) => {
            set_last_error(e.to_string());
            ptr::null_mut()
        }
        Err(_) => {
            set_last_error("panic in traject_edge_from_snapshot_with_key_hex");
            ptr::null_mut()
        }
    }
}

/// Serialize a `TrajectEdgeDb` into a newly allocated `.tedge` buffer.
/// Writes the byte length to `*out_len`. Caller MUST free with `traject_edge_free_bytes(ptr, len)`.
///
/// # Safety
/// `handle` must be a valid handle returned by `traject_edge_open*` and `out_len` must be a valid
/// writable pointer for `size_of::<usize>()` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn traject_edge_save_bytes(
    handle: *mut TrajectEdgeHandle,
    out_len: *mut usize,
) -> *mut u8 {
    clear_last_error();
    if handle.is_null() || out_len.is_null() {
        set_last_error("handle or out_len pointer is null");
        return ptr::null_mut();
    }
    // SAFETY: caller passed a valid writable `out_len` pointer; unaligned write avoids UB even if
    // a foreign caller did not align `out_len` to `align_of::<usize>()`.
    unsafe {
        ptr::write_unaligned(out_len, 0);
    }
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<(*mut u8, usize)> {
        // SAFETY: `handle` is a valid non-null handle from `traject_edge_open*`.
        let h = unsafe { &*handle };
        let db = h
            .inner
            .lock()
            .map_err(|_| DbError::LockPoisoned("edge handle mutex poisoned".into()))?;
        let bytes = db.to_bytes()?;
        let len = bytes.len();
        let buf = alloc_raw(len);
        if len > 0 && buf.is_null() {
            return Err(DbError::Io(std::io::Error::other(
                "out of memory allocating snapshot buffer",
            )));
        }
        if len > 0 {
            // SAFETY: `buf` was just allocated with `len` bytes and does not overlap `bytes`.
            unsafe {
                ptr::copy_nonoverlapping(bytes.as_ptr(), buf, len);
            }
        }
        Ok((buf, len))
    }));
    match res {
        Ok(Ok((buf, len))) => {
            // SAFETY: caller passed a valid writable `out_len` pointer.
            unsafe {
                ptr::write_unaligned(out_len, len);
            }
            buf
        }
        Ok(Err(e)) => {
            set_last_error(e.to_string());
            ptr::null_mut()
        }
        Err(_) => {
            set_last_error("panic in traject_edge_save_bytes");
            ptr::null_mut()
        }
    }
}

/// Close and free a `TrajectEdgeHandle`. Safe to pass NULL.
///
/// # Safety
/// `handle` must be NULL or a live pointer returned by `traject_edge_open*` that is not used
/// concurrently or after this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn traject_edge_close(handle: *mut TrajectEdgeHandle) {
    if handle.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `handle` was allocated by `Box::into_raw` in `traject_edge_open*`.
        unsafe {
            let _ = Box::from_raw(handle);
        }
    }));
}

#[inline(never)]
unsafe fn run_handle_json_export(
    handle: *mut TrajectEdgeHandle,
    json_ptr: *const c_char,
    json_len: usize,
    needs_input: bool,
    panic_label: &'static str,
    f: fn(&mut TrajectEdgeDb, Option<&JsonValue>) -> Result<JsonValue>,
) -> *mut c_char {
    clear_last_error();
    if handle.is_null() || (needs_input && json_ptr.is_null()) {
        set_last_error("handle or input json pointer is null");
        return ptr::null_mut();
    }
    if needs_input
        && let Err(e) =
            validate_ffi_byte_slice(json_ptr as *const u8, json_len, MAX_EDGE_SNAPSHOT_BYTES)
    {
        set_last_error(e.to_string());
        return ptr::null_mut();
    }
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<*mut c_char> {
        let parsed = if needs_input {
            // SAFETY: caller guarantees `json_ptr` is readable for `json_len` bytes and
            // `validate_ffi_byte_slice` verified non-overflowing bounds <= `isize::MAX`.
            let slice = unsafe { std::slice::from_raw_parts(json_ptr as *const u8, json_len) };
            let req_str = std::str::from_utf8(slice)
                .map_err(|e| DbError::InvalidArgument(format!("json input is not valid UTF-8: {e}")))?;
            Some(json::parse(req_str)?)
        } else {
            None
        };
        // SAFETY: `handle` is valid for the duration of the call.
        let h = unsafe { &*handle };
        let mut db = h
            .inner
            .lock()
            .map_err(|_| DbError::LockPoisoned("edge handle mutex poisoned".into()))?;
        let out = f(&mut db, parsed.as_ref())?;
        Ok(string_to_c_ptr(out.to_canonical_string()))
    }));
    match res {
        Ok(Ok(ptr_out)) => ptr_out,
        Ok(Err(e)) => {
            set_last_error(e.to_string());
            ptr::null_mut()
        }
        Err(_) => {
            set_last_error(panic_label);
            ptr::null_mut()
        }
    }
}

/// Unified JSON command dispatcher for all `TrajectEdgeDb` operations.
/// Returns a newly allocated NUL-terminated JSON string (free with `traject_edge_free_str`),
/// or NULL on error (inspect `traject_edge_last_error()`).
///
/// # Safety
/// `handle` must be a valid handle returned by `traject_edge_open*`, and `op_json_ptr` must be
/// valid for reads of `op_json_len` bytes for the duration of this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn traject_edge_exec_json(
    handle: *mut TrajectEdgeHandle,
    op_json_ptr: *const c_char,
    op_json_len: usize,
) -> *mut c_char {
    // SAFETY: delegates validated handle + byte slice directly to `run_handle_json_export`.
    unsafe {
        run_handle_json_export(
            handle,
            op_json_ptr,
            op_json_len,
            true,
            "panic in traject_edge_exec_json",
            |db, req| dispatch_json_op(db, req.unwrap()),
        )
    }
}

/// Return the compact `< 1 KiB` BLAKE3 Prolly-Tree root summary (`root_hash`, `height`,
/// `total_items`, `children`) as a newly allocated NUL-terminated JSON string.
/// Free with `traject_edge_free_str`.
///
/// # Safety
/// `handle` must be a valid handle returned by `traject_edge_open*`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn traject_edge_prolly_summary_json(
    handle: *mut TrajectEdgeHandle,
) -> *mut c_char {
    // SAFETY: delegates validated handle to `run_handle_json_export`.
    unsafe {
        run_handle_json_export(
            handle,
            ptr::null(),
            0,
            false,
            "panic in traject_edge_prolly_summary_json",
            |db, _| Ok(db.prolly_sync_summary().to_json()),
        )
    }
}

/// Return bounded Prolly-Tree children (internal nodes) or leaf entries for the requested
/// JSON array (or `{"hashes":[...]}` / `{"parent_hashes":[...]}`) of 64-char hex node hashes.
/// Free returned string with `traject_edge_free_str`.
///
/// # Safety
/// `handle` must be a valid handle and `hashes_json_ptr` readable for `hashes_json_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn traject_edge_prolly_children_json(
    handle: *mut TrajectEdgeHandle,
    hashes_json_ptr: *const c_char,
    hashes_json_len: usize,
) -> *mut c_char {
    // SAFETY: delegates validated handle + byte slice to `run_handle_json_export`.
    unsafe {
        run_handle_json_export(
            handle,
            hashes_json_ptr,
            hashes_json_len,
            true,
            "panic in traject_edge_prolly_children_json",
            |db, val| prolly_children_json_from_val(db, val.unwrap()),
        )
    }
}

/// Build a cryptographically verifiable `EdgeSyncDelta` containing ONLY the requested Prolly keys
/// (`chunk:<hex>`, `node:<hex>`, `span:<id>`, `mem:<id>`). Accepts either a JSON array of key
/// strings or `{"keys":[...]}` / `{"needed_keys":[...]}`. Free with `traject_edge_free_str`.
///
/// # Safety
/// `handle` must be a valid handle and `keys_json_ptr` readable for `keys_json_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn traject_edge_build_delta_for_keys_json(
    handle: *mut TrajectEdgeHandle,
    keys_json_ptr: *const c_char,
    keys_json_len: usize,
) -> *mut c_char {
    // SAFETY: delegates validated handle + byte slice to `run_handle_json_export`.
    unsafe {
        run_handle_json_export(
            handle,
            keys_json_ptr,
            keys_json_len,
            true,
            "panic in traject_edge_build_delta_for_keys_json",
            |db, val| build_delta_for_keys_json_from_val(db, val.unwrap()),
        )
    }
}

#[inline(never)]
fn prolly_children_json_from_val(db: &TrajectEdgeDb, val: &JsonValue) -> Result<JsonValue> {
    let arr = val
        .as_array()
        .or_else(|| val.get("parent_hashes").and_then(JsonValue::as_array))
        .or_else(|| val.get("hashes").and_then(JsonValue::as_array))
        .ok_or_else(|| {
            DbError::InvalidArgument(
                "expected JSON array of hex hashes or object with 'parent_hashes'/'hashes'".into(),
            )
        })?;
    if arr.len() > 4096 {
        return Err(DbError::PayloadTooLarge(
            "prolly parent_hashes request exceeds safety limit".into(),
        ));
    }
    let mut hashes = Vec::with_capacity(arr.len().min(256));
    for item in arr {
        let s = item
            .as_str()
            .ok_or_else(|| DbError::InvalidArgument("prolly hash entry must be a string".into()))?;
        hashes.push(parse_hash32(s)?);
    }
    let details = db.prolly_children_for_hashes(&hashes);
    let mut m = BTreeMap::new();
    m.insert(
        "nodes".into(),
        JsonValue::Array(details.iter().map(|d| d.to_json()).collect()),
    );
    Ok(JsonValue::Object(m))
}

#[inline(never)]
fn build_delta_for_keys_json_from_val(db: &TrajectEdgeDb, val: &JsonValue) -> Result<JsonValue> {
    let arr = val
        .as_array()
        .or_else(|| val.get("needed_keys").and_then(JsonValue::as_array))
        .or_else(|| val.get("keys").and_then(JsonValue::as_array))
        .ok_or_else(|| {
            DbError::InvalidArgument(
                "expected JSON array of keys or object with 'needed_keys'/'keys'".into(),
            )
        })?;
    if arr.len() > 100_000 {
        return Err(DbError::PayloadTooLarge(
            "needed_keys request exceeds safety limit".into(),
        ));
    }
    let mut keys = Vec::with_capacity(arr.len().min(4096));
    for item in arr {
        let s = item
            .as_str()
            .ok_or_else(|| DbError::InvalidArgument("prolly key entry must be a string".into()))?;
        keys.push(s.to_string());
    }
    Ok(db.build_sync_delta_for_keys(&keys).to_json())
}

// ── JSON Op Dispatcher ───────────────────────────────────────────────────────────────────────────

pub(crate) fn dispatch_json_op(db: &mut TrajectEdgeDb, req: &JsonValue) -> Result<JsonValue> {
    let obj = req
        .as_object()
        .ok_or_else(|| DbError::InvalidArgument("request must be a JSON object".into()))?;
    let op = obj
        .get("op")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| DbError::InvalidArgument("missing string field 'op'".into()))?;

    match op {
        "ingest_span" => {
            let span_val = obj.get("span").unwrap_or(req);
            let span = parse_span_from_json(span_val)?;
            db.ingest_span(span)?;
            let mut m = BTreeMap::new();
            m.insert("ok".into(), JsonValue::Bool(true));
            m.insert("spans".into(), JsonValue::Int(db.stats().spans as i64));
            Ok(JsonValue::Object(m))
        }
        "ingest_messages" => {
            let trace_id = obj
                .get("trace_id")
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            let msgs_arr = obj
                .get("messages")
                .and_then(JsonValue::as_array)
                .ok_or_else(|| DbError::InvalidArgument("missing array 'messages'".into()))?;
            let mut role_contents = Vec::with_capacity(msgs_arr.len());
            for item in msgs_arr {
                if let Some(mo) = item.as_object() {
                    let role = mo
                        .get("role")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("user")
                        .to_string();
                    let content = mo
                        .get("content")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("")
                        .to_string();
                    role_contents.push((role, content));
                } else if let Some(pair) = item.as_array()
                    && pair.len() == 2
                {
                    role_contents.push((
                        pair[0].as_str().unwrap_or("user").to_string(),
                        pair[1].as_str().unwrap_or("").to_string(),
                    ));
                }
            }
            let meta = EdgeSpanMeta {
                span_id: obj.get("span_id").and_then(JsonValue::as_str).map(String::from),
                parent_span_id: obj
                    .get("parent_span_id")
                    .and_then(JsonValue::as_str)
                    .map(String::from),
                name: obj.get("name").and_then(JsonValue::as_str).map(String::from),
                kind: obj.get("kind").and_then(JsonValue::as_str).map(String::from),
                model: obj.get("model").and_then(JsonValue::as_str).map(String::from),
                tool_name: obj
                    .get("tool_name")
                    .and_then(JsonValue::as_str)
                    .map(String::from),
                tool_args: obj
                    .get("tool_args")
                    .and_then(JsonValue::as_str)
                    .map(String::from),
                tool_result: obj
                    .get("tool_result")
                    .and_then(JsonValue::as_str)
                    .map(String::from),
                status: obj.get("status").and_then(JsonValue::as_str).map(String::from),
                error_message: obj
                    .get("error_message")
                    .and_then(JsonValue::as_str)
                    .map(String::from),
                timestamp_ms: obj.get("timestamp_ms").and_then(JsonValue::as_u64).unwrap_or(0),
                latency_ms: obj.get("latency_ms").and_then(JsonValue::as_f64).unwrap_or(0.0),
                input_tokens: obj.get("input_tokens").and_then(JsonValue::as_u64).unwrap_or(0),
                output_tokens: obj.get("output_tokens").and_then(JsonValue::as_u64).unwrap_or(0),
                cost_usd: obj.get("cost_usd").and_then(JsonValue::as_f64).unwrap_or(0.0),
                output_text: obj
                    .get("output_text")
                    .and_then(JsonValue::as_str)
                    .map(String::from),
                attrs: obj
                    .get("attrs")
                    .and_then(JsonValue::as_object)
                    .cloned()
                    .unwrap_or_default(),
            };
            let res = db.ingest_messages(trace_id, &role_contents, meta);
            let mut m = BTreeMap::new();
            m.insert("span_id".into(), JsonValue::String(res.span_id));
            m.insert("trace_id".into(), JsonValue::String(res.trace_id));
            m.insert("head_hash".into(), JsonValue::String(res.head_hash));
            m.insert("total_turns".into(), JsonValue::Int(res.total_turns as i64));
            m.insert(
                "reused_prefix_turns".into(),
                JsonValue::Int(res.reused_prefix_turns as i64),
            );
            m.insert("new_nodes".into(), JsonValue::Int(res.new_nodes as i64));
            m.insert("logical_bytes".into(), JsonValue::Int(res.logical_bytes as i64));
            m.insert(
                "physical_bytes_added".into(),
                JsonValue::Int(res.physical_bytes_added as i64),
            );
            m.insert(
                "kv_cache_reuse_ratio".into(),
                JsonValue::Float(res.kv_cache_reuse_ratio),
            );
            Ok(JsonValue::Object(m))
        }
        "reconstruct_conversation" => {
            let head = obj
                .get("head_hash")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| DbError::InvalidArgument("missing 'head_hash'".into()))?;
            let msgs = db.reconstruct_conversation(head)?;
            let arr: Vec<JsonValue> = msgs
                .into_iter()
                .map(|(role, content)| {
                    let mut o = BTreeMap::new();
                    o.insert("role".into(), JsonValue::String(role));
                    o.insert("content".into(), JsonValue::String(content));
                    JsonValue::Object(o)
                })
                .collect();
            let mut m = BTreeMap::new();
            m.insert("messages".into(), JsonValue::Array(arr));
            Ok(JsonValue::Object(m))
        }
        "put_blob" => {
            let bytes = if let Some(b64) = obj.get("data_b64").and_then(JsonValue::as_str) {
                base64_decode(b64)?
            } else if let Some(txt) = obj.get("text").and_then(JsonValue::as_str) {
                txt.as_bytes().to_vec()
            } else {
                return Err(DbError::InvalidArgument(
                    "put_blob requires 'data_b64' or 'text'".into(),
                ));
            };
            let len = bytes.len();
            let hash = db.put_blob(&bytes);
            let mut m = BTreeMap::new();
            m.insert("hash".into(), JsonValue::String(hash));
            m.insert("bytes".into(), JsonValue::Int(len as i64));
            Ok(JsonValue::Object(m))
        }
        "get_blob" => {
            let hash = obj
                .get("hash")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| DbError::InvalidArgument("missing 'hash'".into()))?;
            let bytes = db.get_blob(hash)?;
            let mut m = BTreeMap::new();
            m.insert("hash".into(), JsonValue::String(hash.to_string()));
            m.insert("bytes".into(), JsonValue::Int(bytes.len() as i64));
            m.insert("data_b64".into(), JsonValue::String(base64_encode(&bytes)));
            Ok(JsonValue::Object(m))
        }
        "put_frame" => {
            let b64 = obj
                .get("data_b64")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| DbError::InvalidArgument("missing 'data_b64'".into()))?;
            let bytes = base64_decode(b64)?;
            let prev = obj.get("prev_frame_hash").and_then(JsonValue::as_str);
            let width = obj.get("width").and_then(JsonValue::as_u64).unwrap_or(0) as u32;
            let height = obj.get("height").and_then(JsonValue::as_u64).unwrap_or(0) as u32;
            let format = obj
                .get("format")
                .and_then(JsonValue::as_str)
                .unwrap_or("rgba8");
            let len = bytes.len();
            let hash = db.put_frame(&bytes, prev, width, height, format)?;
            let mut m = BTreeMap::new();
            m.insert("hash".into(), JsonValue::String(hash));
            m.insert("bytes".into(), JsonValue::Int(len as i64));
            Ok(JsonValue::Object(m))
        }
        "get_frame" => {
            let hash = obj
                .get("hash")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| DbError::InvalidArgument("missing 'hash'".into()))?;
            let bytes = db.get_frame(hash)?;
            let mut m = BTreeMap::new();
            m.insert("hash".into(), JsonValue::String(hash.to_string()));
            m.insert("bytes".into(), JsonValue::Int(bytes.len() as i64));
            m.insert("data_b64".into(), JsonValue::String(base64_encode(&bytes)));
            Ok(JsonValue::Object(m))
        }
        "upsert_vector" => {
            let id = obj
                .get("id")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| DbError::InvalidArgument("missing 'id'".into()))?;
            let namespace = obj
                .get("namespace")
                .and_then(JsonValue::as_str)
                .unwrap_or("default");
            let vector = parse_f32_vec(obj.get("vector"), "vector")?;
            let text = obj.get("text").and_then(JsonValue::as_str);
            let metadata = obj
                .get("metadata")
                .and_then(JsonValue::as_object)
                .cloned()
                .unwrap_or_default();
            db.upsert_vector(id, namespace, &vector, text, metadata)?;
            let mut m = BTreeMap::new();
            m.insert("ok".into(), JsonValue::Bool(true));
            Ok(JsonValue::Object(m))
        }
        "search_vectors" => {
            let vector = parse_f32_vec(obj.get("vector"), "vector")?;
            let namespace = obj.get("namespace").and_then(JsonValue::as_str);
            let top_k = obj.get("top_k").and_then(JsonValue::as_u64).unwrap_or(10) as usize;
            let metric = obj
                .get("metric")
                .and_then(JsonValue::as_str)
                .map(EdgeDistanceMetric::parse)
                .unwrap_or_default();
            let hits = db.search_vectors_with_metric(&vector, namespace, top_k, metric);
            Ok(hits_to_json(hits))
        }
        "search_vectors_rabitq4" => {
            let vector = parse_f32_vec(obj.get("vector"), "vector")?;
            let namespace = obj.get("namespace").and_then(JsonValue::as_str);
            let top_k = obj.get("top_k").and_then(JsonValue::as_u64).unwrap_or(10) as usize;
            let metric = obj
                .get("metric")
                .and_then(JsonValue::as_str)
                .map(EdgeDistanceMetric::parse)
                .unwrap_or_default();
            let hits = db.search_vectors_rabitq4_with_metric(&vector, namespace, top_k, metric);
            Ok(hits_to_json(hits))
        }
        "search_text" => {
            let query = obj
                .get("query")
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            let namespace = obj.get("namespace").and_then(JsonValue::as_str);
            let top_k = obj.get("top_k").and_then(JsonValue::as_u64).unwrap_or(10) as usize;
            let hits = db.search_text(query, namespace, top_k);
            Ok(hits_to_json(hits))
        }
        "hybrid_search" => {
            let query = obj
                .get("query")
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            let vector = if let Some(v) = obj.get("vector") {
                if matches!(v, JsonValue::Null) {
                    None
                } else {
                    Some(parse_f32_vec(Some(v), "vector")?)
                }
            } else {
                None
            };
            let namespace = obj.get("namespace").and_then(JsonValue::as_str);
            let top_k = obj.get("top_k").and_then(JsonValue::as_u64).unwrap_or(10) as usize;
            let hits = db.hybrid_search(query, vector.as_deref(), namespace, top_k);
            Ok(hits_to_json(hits))
        }
        "remember" => {
            let id = obj
                .get("id")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| DbError::InvalidArgument("missing 'id'".into()))?;
            let user_id = obj
                .get("user_id")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| DbError::InvalidArgument("missing 'user_id'".into()))?;
            let content = obj
                .get("content")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| DbError::InvalidArgument("missing 'content'".into()))?;
            let embedding = if let Some(v) = obj.get("embedding") {
                if matches!(v, JsonValue::Null) {
                    None
                } else {
                    Some(parse_f32_vec(Some(v), "embedding")?)
                }
            } else {
                None
            };
            let valid_from_ms = obj
                .get("valid_from_ms")
                .and_then(JsonValue::as_u64)
                .unwrap_or(0);
            let importance = obj
                .get("importance")
                .and_then(JsonValue::as_f64)
                .unwrap_or(0.5) as f32;
            db.remember(id, user_id, content, embedding, valid_from_ms, importance)?;
            let mut m = BTreeMap::new();
            m.insert("ok".into(), JsonValue::Bool(true));
            Ok(JsonValue::Object(m))
        }
        "recall_memory" => {
            let user_id = obj
                .get("user_id")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| DbError::InvalidArgument("missing 'user_id'".into()))?;
            let query = obj
                .get("query")
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            let vector = if let Some(v) = obj.get("vector") {
                if matches!(v, JsonValue::Null) {
                    None
                } else {
                    Some(parse_f32_vec(Some(v), "vector")?)
                }
            } else {
                None
            };
            let as_of_ms = obj.get("as_of_ms").and_then(JsonValue::as_u64);
            let top_k = obj.get("top_k").and_then(JsonValue::as_u64).unwrap_or(5) as usize;
            let hits = db.recall_memory(user_id, query, vector.as_deref(), as_of_ms, top_k);
            let arr: Vec<JsonValue> = hits
                .into_iter()
                .map(|h| {
                    let mut o = BTreeMap::new();
                    o.insert("id".into(), JsonValue::String(h.id));
                    o.insert("user_id".into(), JsonValue::String(h.user_id));
                    o.insert("content".into(), JsonValue::String(h.content));
                    o.insert("score".into(), JsonValue::Float(h.score));
                    o.insert("valid_from_ms".into(), JsonValue::Int(h.valid_from_ms as i64));
                    o.insert(
                        "valid_until_ms".into(),
                        h.valid_until_ms
                            .map(|v| JsonValue::Int(v as i64))
                            .unwrap_or(JsonValue::Null),
                    );
                    o.insert("importance".into(), JsonValue::Float(h.importance as f64));
                    let nbrs: Vec<JsonValue> = h
                        .neighbors
                        .into_iter()
                        .map(|n| {
                            let mut no = BTreeMap::new();
                            no.insert("relation".into(), JsonValue::String(n.relation));
                            no.insert("direction".into(), JsonValue::String(n.direction));
                            no.insert("target_id".into(), JsonValue::String(n.target_id));
                            no.insert(
                                "target_content".into(),
                                n.target_content
                                    .map_or(JsonValue::Null, JsonValue::String),
                            );
                            JsonValue::Object(no)
                        })
                        .collect();
                    o.insert("neighbors".into(), JsonValue::Array(nbrs));
                    JsonValue::Object(o)
                })
                .collect();
            let mut m = BTreeMap::new();
            m.insert("hits".into(), JsonValue::Array(arr));
            Ok(JsonValue::Object(m))
        }
        "invalidate_memory" => {
            let id = obj
                .get("id")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| DbError::InvalidArgument("missing 'id'".into()))?;
            let invalid_at_ms = obj
                .get("invalid_at_ms")
                .and_then(JsonValue::as_u64)
                .unwrap_or(0);
            let invalidated = db.invalidate_memory(id, invalid_at_ms);
            let mut m = BTreeMap::new();
            m.insert("ok".into(), JsonValue::Bool(true));
            m.insert("invalidated".into(), JsonValue::Bool(invalidated));
            Ok(JsonValue::Object(m))
        }
        "add_memory_edge" => {
            let from_id = obj
                .get("from_id")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| DbError::InvalidArgument("missing 'from_id'".into()))?;
            let relation = obj
                .get("relation")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| DbError::InvalidArgument("missing 'relation'".into()))?;
            let to_id = obj
                .get("to_id")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| DbError::InvalidArgument("missing 'to_id'".into()))?;
            db.add_memory_edge(from_id, relation, to_id);
            let mut m = BTreeMap::new();
            m.insert("ok".into(), JsonValue::Bool(true));
            Ok(JsonValue::Object(m))
        }
        "ingest_sensor_frame" => {
            let episode_id = obj
                .get("episode_id")
                .and_then(JsonValue::as_str)
                .unwrap_or("default");
            let timestamp_ms = obj
                .get("timestamp_ms")
                .and_then(JsonValue::as_u64)
                .unwrap_or(0);
            let modality = obj
                .get("modality")
                .and_then(JsonValue::as_str)
                .unwrap_or("imu");
            let values = parse_f32_vec(obj.get("values"), "values")?;
            db.ingest_sensor_frame(episode_id, timestamp_ms, modality, values);
            let mut m = BTreeMap::new();
            m.insert("ok".into(), JsonValue::Bool(true));
            Ok(JsonValue::Object(m))
        }
        "get_sensor_frames" => {
            let ep = obj.get("episode_id").and_then(JsonValue::as_str);
            let md = obj.get("modality").and_then(JsonValue::as_str);
            let frames = db.get_sensor_frames(ep, md)?;
            let arr: Vec<JsonValue> = frames
                .into_iter()
                .map(|f| {
                    let mut o = BTreeMap::new();
                    o.insert("episode_id".into(), JsonValue::String(f.episode_id));
                    o.insert("timestamp_ms".into(), JsonValue::Int(f.timestamp_ms as i64));
                    o.insert("modality".into(), JsonValue::String(f.modality));
                    o.insert(
                        "values".into(),
                        JsonValue::Array(
                            f.values
                                .into_iter()
                                .map(|v| JsonValue::Float(v as f64))
                                .collect(),
                        ),
                    );
                    JsonValue::Object(o)
                })
                .collect();
            let mut m = BTreeMap::new();
            m.insert("frames".into(), JsonValue::Array(arr));
            Ok(JsonValue::Object(m))
        }
        "match_trajectory" => {
            let pattern = obj
                .get("pattern")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| DbError::InvalidArgument("missing 'pattern'".into()))?;
            let traces = db.match_trajectory(pattern);
            let mut m = BTreeMap::new();
            m.insert(
                "traces".into(),
                JsonValue::Array(traces.into_iter().map(JsonValue::String).collect()),
            );
            Ok(JsonValue::Object(m))
        }
        "detect_agent_loops" => {
            let min_repeats = obj
                .get("min_repeats")
                .and_then(JsonValue::as_u64)
                .unwrap_or(3) as usize;
            let loops = db.detect_agent_loops(min_repeats);
            let arr: Vec<JsonValue> = loops
                .into_iter()
                .map(|lp| {
                    let mut o = BTreeMap::new();
                    o.insert("trace_id".into(), JsonValue::String(lp.trace_id));
                    o.insert("step_signature".into(), JsonValue::String(lp.step_signature));
                    o.insert("repeat_count".into(), JsonValue::Int(lp.repeat_count as i64));
                    o.insert("start_index".into(), JsonValue::Int(lp.start_index as i64));
                    o.insert(
                        "span_ids".into(),
                        JsonValue::Array(lp.span_ids.into_iter().map(JsonValue::String).collect()),
                    );
                    JsonValue::Object(o)
                })
                .collect();
            let mut m = BTreeMap::new();
            m.insert("loops".into(), JsonValue::Array(arr));
            Ok(JsonValue::Object(m))
        }
        "kv_cache_stats" => Ok(kv_cache_stats_to_json(&db.kv_cache_stats())),
        "dedup_stats" => Ok(dedup_stats_to_json(&db.dedup_stats())),
        "query_sql" => {
            let sql = obj
                .get("sql")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| DbError::InvalidArgument("missing 'sql'".into()))?;
            let qr = db.query_sql(sql)?;
            let mut m = BTreeMap::new();
            m.insert(
                "columns".into(),
                JsonValue::Array(qr.columns.into_iter().map(JsonValue::String).collect()),
            );
            let row_count = qr.rows.len();
            m.insert(
                "rows".into(),
                JsonValue::Array(qr.rows.into_iter().map(JsonValue::Array).collect()),
            );
            m.insert("row_count".into(), JsonValue::Int(row_count as i64));
            Ok(JsonValue::Object(m))
        }
        "export_ndjson" => {
            let mut m = BTreeMap::new();
            m.insert("ndjson".into(), JsonValue::String(db.export_spans_ndjson()));
            Ok(JsonValue::Object(m))
        }
        "import_ndjson" => {
            let ndjson = obj
                .get("ndjson")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| DbError::InvalidArgument("missing 'ndjson'".into()))?;
            let imported = db.import_spans_ndjson(ndjson)?;
            let mut m = BTreeMap::new();
            m.insert("imported".into(), JsonValue::Int(imported as i64));
            Ok(JsonValue::Object(m))
        }
        "stats" => Ok(edge_stats_to_json(&db.stats())),
        "enable_wal" | "configure_wal" => {
            let enabled = obj.get("enabled").and_then(JsonValue::as_bool).unwrap_or(true);
            db.enable_wal(enabled);
            if let Some(sync) = obj.get("sync").and_then(JsonValue::as_bool) {
                db.set_wal_sync(sync);
            }
            if let Some(thresh) = obj
                .get("checkpoint_threshold_bytes")
                .and_then(JsonValue::as_u64)
            {
                db.set_wal_checkpoint_threshold(thresh as usize);
            }
            Ok(db.wal_stats().to_json())
        }
        "wal_stats" => Ok(db.wal_stats().to_json()),
        "export_wal_bytes" => {
            let wal = db.export_wal_bytes();
            let mut m = BTreeMap::new();
            m.insert("bytes".into(), JsonValue::Int(wal.len() as i64));
            m.insert("data_b64".into(), JsonValue::String(base64_encode(&wal)));
            m.insert("wal_stats".into(), db.wal_stats().to_json());
            Ok(JsonValue::Object(m))
        }
        "apply_wal_bytes" => {
            let b64 = obj
                .get("data_b64")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| DbError::InvalidArgument("missing 'data_b64'".into()))?;
            let bytes = base64_decode(b64)?;
            let rep = db.apply_wal_bytes(&bytes)?;
            Ok(rep.to_json())
        }
        "checkpoint" => {
            let rep = db.checkpoint()?;
            Ok(rep.to_json())
        }
        "sync_manifest" => Ok(db.sync_manifest().to_json()),
        "build_sync_delta" => {
            let mut known: HashSet<String> = HashSet::new();
            if let Some(arr) = obj
                .get("remote_known_chunk_hashes")
                .or_else(|| obj.get("known_chunk_hashes"))
                .and_then(JsonValue::as_array)
            {
                for item in arr {
                    if let Some(h) = item.as_str() {
                        known.insert(h.to_string());
                    }
                }
            }
            let since = obj
                .get("since_span_count")
                .and_then(JsonValue::as_u64)
                .unwrap_or(0) as usize;
            Ok(db.build_sync_delta(&known, since).to_json())
        }
        "apply_sync_delta" => {
            let delta_val = obj.get("delta").unwrap_or(req);
            let delta = EdgeSyncDelta::from_json(delta_val)?;
            let res = db.apply_sync_delta(&delta)?;
            Ok(res.to_json())
        }
        "prolly_sync_summary" => Ok(db.prolly_sync_summary().to_json()),
        "prolly_children_for_hashes" => prolly_children_json_from_val(db, req),
        "build_sync_delta_for_keys" => build_delta_for_keys_json_from_val(db, req),
        #[cfg(not(target_arch = "wasm32"))]
        "open_persistent" => {
            let path = obj
                .get("path")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| DbError::InvalidArgument("missing 'path'".into()))?;
            let sync = obj.get("sync").and_then(JsonValue::as_bool).unwrap_or(false);
            let thresh = obj
                .get("checkpoint_threshold_bytes")
                .and_then(JsonValue::as_u64)
                .map(|v| v as usize)
                .unwrap_or(DEFAULT_WAL_CHECKPOINT_THRESHOLD_BYTES);
            let loaded = if let Some(mut key) = db.encryption_key_copy() {
                let wal_path = TrajectEdgeDb::wal_path_for(path);
                let res = TrajectEdgeDb::open_with_wal_encrypted_options(
                    path, wal_path, key, sync, thresh,
                );
                xchacha20::zeroize_bytes(&mut key);
                res?
            } else {
                TrajectEdgeDb::open_persistent_with_options(path, sync, thresh)?
            };
            *db = loaded;
            let mut m = BTreeMap::new();
            m.insert("ok".into(), JsonValue::Bool(true));
            m.insert("stats".into(), edge_stats_to_json(&db.stats()));
            m.insert("wal_stats".into(), db.wal_stats().to_json());
            Ok(JsonValue::Object(m))
        }
        #[cfg(not(target_arch = "wasm32"))]
        "save_file" => {
            let path = obj
                .get("path")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| DbError::InvalidArgument("missing 'path'".into()))?;
            let written = db.save_file(path)?;
            let mut m = BTreeMap::new();
            m.insert("ok".into(), JsonValue::Bool(true));
            m.insert("bytes".into(), JsonValue::Int(written as i64));
            Ok(JsonValue::Object(m))
        }
        #[cfg(not(target_arch = "wasm32"))]
        "open_file" => {
            let path = obj
                .get("path")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| DbError::InvalidArgument("missing 'path'".into()))?;
            let loaded = if let Some(mut key) = db.encryption_key_copy() {
                let res = TrajectEdgeDb::open_encrypted(path, key);
                xchacha20::zeroize_bytes(&mut key);
                res?
            } else {
                TrajectEdgeDb::open_file(path)?
            };
            *db = loaded;
            let mut m = BTreeMap::new();
            m.insert("ok".into(), JsonValue::Bool(true));
            m.insert("stats".into(), edge_stats_to_json(&db.stats()));
            Ok(JsonValue::Object(m))
        }
        other => Err(DbError::InvalidArgument(format!(
            "unsupported traject_edge op '{other}'"
        ))),
    }
}

fn parse_f32_vec(val: Option<&JsonValue>, field: &str) -> Result<Vec<f32>> {
    let arr = val
        .and_then(JsonValue::as_array)
        .ok_or_else(|| DbError::InvalidArgument(format!("missing array '{field}'")))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let f = item
            .as_f64()
            .ok_or_else(|| DbError::InvalidArgument(format!("non-numeric element in '{field}'")))?;
        out.push(f as f32);
    }
    Ok(out)
}

fn hits_to_json(hits: Vec<EdgeSearchHit>) -> JsonValue {
    let arr: Vec<JsonValue> = hits
        .into_iter()
        .map(|h| {
            let mut o = BTreeMap::new();
            o.insert("id".into(), JsonValue::String(h.id));
            o.insert("kind".into(), JsonValue::String(h.kind));
            o.insert("namespace".into(), JsonValue::String(h.namespace));
            o.insert("score".into(), JsonValue::Float(h.score));
            o.insert(
                "text".into(),
                h.text.map_or(JsonValue::Null, JsonValue::String),
            );
            o.insert("metadata".into(), JsonValue::Object(h.metadata));
            JsonValue::Object(o)
        })
        .collect();
    let mut m = BTreeMap::new();
    m.insert("hits".into(), JsonValue::Array(arr));
    JsonValue::Object(m)
}

pub fn kv_cache_stats_to_json(kv: &EdgeKvCacheStats) -> JsonValue {
    let mut m = BTreeMap::new();
    m.insert(
        "total_conversations".into(),
        JsonValue::Int(kv.total_conversations as i64),
    );
    m.insert(
        "total_merkle_nodes".into(),
        JsonValue::Int(kv.total_merkle_nodes as i64),
    );
    m.insert(
        "total_logical_bytes".into(),
        JsonValue::Int(kv.total_logical_bytes as i64),
    );
    m.insert(
        "total_physical_bytes".into(),
        JsonValue::Int(kv.total_physical_bytes as i64),
    );
    m.insert(
        "compression_dedup_ratio".into(),
        JsonValue::Float(kv.compression_dedup_ratio),
    );
    m.insert(
        "total_turns_ingested".into(),
        JsonValue::Int(kv.total_turns_ingested as i64),
    );
    m.insert(
        "reused_prefix_turns".into(),
        JsonValue::Int(kv.reused_prefix_turns as i64),
    );
    m.insert(
        "kv_cache_reuse_ratio".into(),
        JsonValue::Float(kv.kv_cache_reuse_ratio),
    );
    let cliffs: Vec<JsonValue> = kv
        .cache_bust_cliffs
        .iter()
        .map(|c| {
            let mut co = BTreeMap::new();
            co.insert("trace_id".into(), JsonValue::String(c.trace_id.clone()));
            co.insert("span_id".into(), JsonValue::String(c.span_id.clone()));
            co.insert("turn_index".into(), JsonValue::Int(c.turn_index as i64));
            co.insert("total_turns".into(), JsonValue::Int(c.total_turns as i64));
            co.insert(
                "previous_reuse_ratio".into(),
                JsonValue::Float(c.previous_reuse_ratio),
            );
            co.insert(
                "current_reuse_ratio".into(),
                JsonValue::Float(c.current_reuse_ratio),
            );
            co.insert(
                "busted_tokens_est".into(),
                JsonValue::Int(c.busted_tokens_est as i64),
            );
            JsonValue::Object(co)
        })
        .collect();
    m.insert("cache_bust_cliffs".into(), JsonValue::Array(cliffs));
    JsonValue::Object(m)
}

pub fn dedup_stats_to_json(d: &EdgeDedupStats) -> JsonValue {
    let mut m = BTreeMap::new();
    m.insert(
        "logical_bytes_total".into(),
        JsonValue::Int(d.logical_bytes_total as i64),
    );
    m.insert(
        "stored_bytes_total".into(),
        JsonValue::Int(d.stored_bytes_total as i64),
    );
    m.insert("dedup_ratio".into(), JsonValue::Float(d.dedup_ratio));
    m.insert("unique_chunks".into(), JsonValue::Int(d.unique_chunks as i64));
    m.insert(
        "total_chunk_refs".into(),
        JsonValue::Int(d.total_chunk_refs as i64),
    );
    m.insert(
        "chunk_logical_bytes".into(),
        JsonValue::Int(d.chunk_logical_bytes as i64),
    );
    m.insert(
        "chunk_stored_bytes".into(),
        JsonValue::Int(d.chunk_stored_bytes as i64),
    );
    m.insert(
        "unique_strings".into(),
        JsonValue::Int(d.unique_strings as i64),
    );
    m.insert(
        "total_string_refs".into(),
        JsonValue::Int(d.total_string_refs as i64),
    );
    m.insert(
        "string_logical_bytes".into(),
        JsonValue::Int(d.string_logical_bytes as i64),
    );
    m.insert(
        "string_stored_bytes".into(),
        JsonValue::Int(d.string_stored_bytes as i64),
    );
    m.insert(
        "unique_vectors".into(),
        JsonValue::Int(d.unique_vectors as i64),
    );
    m.insert(
        "total_vector_refs".into(),
        JsonValue::Int(d.total_vector_refs as i64),
    );
    m.insert(
        "vector_logical_bytes".into(),
        JsonValue::Int(d.vector_logical_bytes as i64),
    );
    m.insert(
        "vector_stored_bytes".into(),
        JsonValue::Int(d.vector_stored_bytes as i64),
    );
    m.insert("frames_stored".into(), JsonValue::Int(d.frames_stored as i64));
    m.insert(
        "frame_logical_bytes".into(),
        JsonValue::Int(d.frame_logical_bytes as i64),
    );
    m.insert(
        "frame_stored_bytes".into(),
        JsonValue::Int(d.frame_stored_bytes as i64),
    );
    m.insert(
        "sensor_frames_stored".into(),
        JsonValue::Int(d.sensor_frames_stored as i64),
    );
    m.insert(
        "sensor_logical_bytes".into(),
        JsonValue::Int(d.sensor_logical_bytes as i64),
    );
    m.insert(
        "sensor_stored_bytes".into(),
        JsonValue::Int(d.sensor_stored_bytes as i64),
    );
    JsonValue::Object(m)
}

pub fn edge_stats_to_json(s: &EdgeStats) -> JsonValue {
    let mut m = BTreeMap::new();
    m.insert("spans".into(), JsonValue::Int(s.spans as i64));
    m.insert("merkle_nodes".into(), JsonValue::Int(s.merkle_nodes as i64));
    m.insert("blobs".into(), JsonValue::Int(s.blobs as i64));
    m.insert("vectors".into(), JsonValue::Int(s.vectors as i64));
    m.insert("memories".into(), JsonValue::Int(s.memories as i64));
    m.insert("memory_edges".into(), JsonValue::Int(s.memory_edges as i64));
    m.insert("frames".into(), JsonValue::Int(s.frames as i64));
    m.insert("sensor_frames".into(), JsonValue::Int(s.sensor_frames as i64));
    m.insert("kv_cache".into(), kv_cache_stats_to_json(&s.kv_cache));
    m.insert("dedup".into(), dedup_stats_to_json(&s.dedup));
    JsonValue::Object(m)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CStr;

    fn call_op(handle: *mut TrajectEdgeHandle, op_json: &str) -> JsonValue {
        let ptr = unsafe {
            traject_edge_exec_json(handle, op_json.as_ptr() as *const c_char, op_json.len())
        };
        assert!(!ptr.is_null(), "op failed: {:?}", unsafe {
            let e = traject_edge_last_error();
            if e.is_null() {
                None
            } else {
                Some(CStr::from_ptr(e).to_string_lossy().into_owned())
            }
        });
        let out = unsafe { CStr::from_ptr(ptr).to_str().unwrap().to_string() };
        unsafe { traject_edge_free_str(ptr) };
        json::parse(&out).unwrap()
    }

    #[test]
    fn test_c_abi_end_to_end_roundtrip() {
        let ver = unsafe { CStr::from_ptr(traject_edge_version()).to_str().unwrap() };
        assert!(ver.ends_with("-edge"));
        assert_eq!(traject_edge_ptr_size(), std::mem::size_of::<usize>());

        // Alloc/dealloc smoke test + pointer alignment guarantee for `*mut usize`
        let buf = traject_edge_alloc(std::mem::size_of::<usize>());
        assert!(!buf.is_null());
        assert_eq!((buf as usize) % std::mem::align_of::<usize>(), 0);
        unsafe { traject_edge_dealloc(buf, std::mem::size_of::<usize>()) };

        let h = traject_edge_open();
        assert!(!h.is_null());

        let r1 = call_op(
            h,
            r#"{"op":"ingest_messages","trace_id":"t1","model":"phi-4-mini","messages":[{"role":"system","content":"be brief"},{"role":"user","content":"hello edge"}]}"#,
        );
        let head = r1.get("head_hash").unwrap().as_str().unwrap().to_string();
        assert_eq!(head.len(), 64);

        let _ = call_op(
            h,
            r#"{"op":"upsert_vector","id":"v1","namespace":"docs","vector":[1.0,0.0,0.5,0.0],"text":"edge wasm database"}"#,
        );
        let _ = call_op(
            h,
            r#"{"op":"remember","id":"mem1","user_id":"alice","content":"Alice uses an iPhone 16 Pro","valid_from_ms":1000,"importance":0.9}"#,
        );
        let blob_r = call_op(h, r#"{"op":"put_blob","text":"universal dedup payload"}"#);
        let blob_h = blob_r.get("hash").unwrap().as_str().unwrap().to_string();

        // Save to binary snapshot buffer
        let mut out_len: usize = 0;
        let bytes_ptr = unsafe { traject_edge_save_bytes(h, &mut out_len) };
        assert!(!bytes_ptr.is_null());
        assert!(out_len > 14);

        // Open a second handle from the saved bytes!
        let h2 = unsafe { traject_edge_open_bytes(bytes_ptr, out_len) };
        assert!(!h2.is_null());
        unsafe {
            traject_edge_free_bytes(bytes_ptr, out_len);
            traject_edge_close(h);
        }

        // Query & verify everything survived roundtrip across ABI boundary
        let qr = call_op(h2, r#"{"op":"query_sql","sql":"SELECT COUNT(*) FROM spans"}"#);
        assert_eq!(qr.get("rows").unwrap().get_index(0).unwrap().get_index(0).unwrap().as_i64(), Some(1));

        let rec = call_op(
            h2,
            &format!(r#"{{"op":"reconstruct_conversation","head_hash":"{head}"}}"#),
        );
        assert_eq!(rec.get("messages").unwrap().as_array().unwrap().len(), 2);

        let gb = call_op(h2, &format!(r#"{{"op":"get_blob","hash":"{blob_h}"}}"#));
        assert_eq!(gb.get("bytes").unwrap().as_i64(), Some(23));

        let mem = call_op(
            h2,
            r#"{"op":"recall_memory","user_id":"alice","query":"iPhone","top_k":3}"#,
        );
        assert_eq!(mem.get("hits").unwrap().as_array().unwrap().len(), 1);

        // Error reporting + oversized FFI slice rejection (no UB / no deref)
        let bad = unsafe { traject_edge_exec_json(h2, b"{bad".as_ptr() as *const c_char, 4) };
        assert!(bad.is_null());
        assert!(!traject_edge_last_error().is_null());

        let huge_open = unsafe { traject_edge_open_bytes(b"x".as_ptr(), usize::MAX) };
        assert!(huge_open.is_null());
        let huge_exec =
            unsafe { traject_edge_exec_json(h2, b"x".as_ptr() as *const c_char, usize::MAX) };
        assert!(huge_exec.is_null());

        unsafe { traject_edge_close(h2) };
    }

    #[test]
    fn test_c_abi_wal_and_merkle_delta_sync() {
        let h1 = traject_edge_open();
        let h2 = traject_edge_open();
        assert!(!h1.is_null() && !h2.is_null());

        let ws = call_op(h1, r#"{"op":"enable_wal","enabled":true}"#);
        assert_eq!(ws.get("enabled").and_then(JsonValue::as_bool), Some(true));

        let _ = call_op(
            h1,
            r#"{"op":"ingest_messages","trace_id":"t-abi","messages":[{"role":"system","content":"abi sys"},{"role":"user","content":"abi hello"}]}"#,
        );
        let _ = call_op(
            h1,
            r#"{"op":"remember","id":"m-abi","user_id":"u1","content":"Edge WAL via C ABI","valid_from_ms":1000,"importance":0.85}"#,
        );

        // Export WAL bytes & replay on h2
        let wal_out = call_op(h1, r#"{"op":"export_wal_bytes"}"#);
        let wal_b64 = wal_out.get("data_b64").unwrap().as_str().unwrap();
        assert!(wal_out.get("bytes").unwrap().as_i64().unwrap() > 21);

        let rep = call_op(
            h2,
            &format!(r#"{{"op":"apply_wal_bytes","data_b64":"{wal_b64}"}}"#),
        );
        assert_eq!(rep.get("frames_replayed").unwrap().as_i64(), Some(2));

        // Checkpoint h1 clears WAL frames
        let ck = call_op(h1, r#"{"op":"checkpoint"}"#);
        assert_eq!(ck.get("wal_frames_cleared").unwrap().as_i64(), Some(2));

        // Merkle delta sync: add 1 more span on h1, sync ONLY delta to h2
        let _ = call_op(
            h1,
            r#"{"op":"ingest_messages","trace_id":"t-abi","messages":[{"role":"system","content":"abi sys"},{"role":"user","content":"abi hello"},{"role":"assistant","content":"abi reply"}]}"#,
        );
        let m2 = call_op(h2, r#"{"op":"sync_manifest"}"#);
        let mut req_delta = BTreeMap::new();
        req_delta.insert("op".into(), JsonValue::String("build_sync_delta".into()));
        req_delta.insert(
            "remote_known_chunk_hashes".into(),
            m2.get("chunk_hashes").unwrap().clone(),
        );
        req_delta.insert("since_span_count".into(), JsonValue::Int(1));
        let delta = call_op(h1, &JsonValue::Object(req_delta).to_canonical_string());
        assert_eq!(delta.get("chunks").unwrap().as_array().unwrap().len(), 1);

        let mut req_apply = BTreeMap::new();
        req_apply.insert("op".into(), JsonValue::String("apply_sync_delta".into()));
        req_apply.insert("delta".into(), delta);
        let applied = call_op(h2, &JsonValue::Object(req_apply).to_canonical_string());
        assert_eq!(applied.get("spans_inserted").unwrap().as_i64(), Some(1));
        assert_eq!(applied.get("chunks_inserted").unwrap().as_i64(), Some(1));

        unsafe {
            traject_edge_close(h1);
            traject_edge_close(h2);
        }
    }

    #[test]
    fn test_c_abi_prolly_sync_exports_and_rabitq4_search() {
        let h1 = traject_edge_open();
        let h2 = traject_edge_open();
        assert!(!h1.is_null() && !h2.is_null());

        let _ = call_op(
            h1,
            r#"{"op":"ingest_messages","trace_id":"t-prolly","span_id":"sp-p1","messages":[{"role":"system","content":"sys prompt"},{"role":"user","content":"hello prolly"}]}"#,
        );
        let _ = call_op(
            h1,
            r#"{"op":"remember","id":"m-p1","user_id":"alice","content":"Prolly tree sync memory","valid_from_ms":1000,"importance":0.9}"#,
        );

        // 1. Direct C-ABI `traject_edge_prolly_summary_json`
        let sum1_ptr = unsafe { traject_edge_prolly_summary_json(h1) };
        assert!(!sum1_ptr.is_null());
        let sum1_str = unsafe { CStr::from_ptr(sum1_ptr).to_str().unwrap().to_string() };
        unsafe { traject_edge_free_str(sum1_ptr) };
        let sum1 = json::parse(&sum1_str).unwrap();
        assert_eq!(sum1.get("total_items").and_then(JsonValue::as_i64), Some(7));
        assert_eq!(sum1.get("height").and_then(JsonValue::as_i64), Some(1));
        let root_hash = sum1.get("root_hash").and_then(JsonValue::as_str).unwrap().to_string();

        // 2. Direct C-ABI `traject_edge_prolly_children_json`
        let req_hashes = format!(r#"["{root_hash}"]"#);
        let ch_ptr = unsafe {
            traject_edge_prolly_children_json(
                h1,
                req_hashes.as_ptr() as *const c_char,
                req_hashes.len(),
            )
        };
        assert!(!ch_ptr.is_null());
        let ch_str = unsafe { CStr::from_ptr(ch_ptr).to_str().unwrap().to_string() };
        unsafe { traject_edge_free_str(ch_ptr) };
        let ch_val = json::parse(&ch_str).unwrap();
        let nodes = ch_val.get("nodes").and_then(JsonValue::as_array).unwrap();
        assert_eq!(nodes.len(), 1);
        let entries = nodes[0].get("entries").and_then(JsonValue::as_array).unwrap();
        assert_eq!(entries.len(), 7);
        let keys: Vec<JsonValue> = entries
            .iter()
            .map(|e| e.get("key").unwrap().clone())
            .collect();

        // 3. Direct C-ABI `traject_edge_build_delta_for_keys_json` -> apply on h2 -> root hashes match!
        let keys_json = JsonValue::Array(keys).to_canonical_string();
        let delta_ptr = unsafe {
            traject_edge_build_delta_for_keys_json(
                h1,
                keys_json.as_ptr() as *const c_char,
                keys_json.len(),
            )
        };
        assert!(!delta_ptr.is_null());
        let delta_str = unsafe { CStr::from_ptr(delta_ptr).to_str().unwrap().to_string() };
        unsafe { traject_edge_free_str(delta_ptr) };
        let delta = json::parse(&delta_str).unwrap();

        let mut apply_req = BTreeMap::new();
        apply_req.insert("op".into(), JsonValue::String("apply_sync_delta".into()));
        apply_req.insert("delta".into(), delta);
        let applied = call_op(h2, &JsonValue::Object(apply_req).to_canonical_string());
        assert_eq!(applied.get("spans_inserted").and_then(JsonValue::as_i64), Some(1));
        assert_eq!(applied.get("memories_inserted").and_then(JsonValue::as_i64), Some(1));

        let sum2 = call_op(h2, r#"{"op":"prolly_sync_summary"}"#);
        assert_eq!(sum2.get("root_hash").and_then(JsonValue::as_str), Some(root_hash.as_str()));

        // 4. Error handling: null handle & invalid hex rejected cleanly
        assert!(unsafe { traject_edge_prolly_summary_json(ptr::null_mut()) }.is_null());
        let bad_hex = r#"["not-a-valid-hex-hash"]"#;
        assert!(unsafe {
            traject_edge_prolly_children_json(h1, bad_hex.as_ptr() as *const c_char, bad_hex.len())
        }
        .is_null());

        // 5. `search_vectors_rabitq4` JSON op
        let _ = call_op(
            h1,
            r#"{"op":"upsert_vector","id":"rq1","namespace":"v","vector":[1,0,0,0,1,0,0,0,1,0,0,0,1,0,0,0]}"#,
        );
        let _ = call_op(
            h1,
            r#"{"op":"upsert_vector","id":"rq2","namespace":"v","vector":[0,1,0,0,0,1,0,0,0,1,0,0,0,1,0,0]}"#,
        );
        let rqh = call_op(
            h1,
            r#"{"op":"search_vectors_rabitq4","namespace":"v","vector":[1,0,0,0,1,0,0,0,1,0,0,0,1,0,0,0],"top_k":2}"#,
        );
        let hits = rqh.get("hits").and_then(JsonValue::as_array).unwrap();
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].get("id").and_then(JsonValue::as_str), Some("rq1"));

        unsafe {
            traject_edge_close(h1);
            traject_edge_close(h2);
        }
    }

    #[test]
    fn test_c_abi_xchacha20_encryption_exports_and_fail_closed() {
        // 1. Entropy seeding (valid 32B & invalid < 16B / null)
        let seed = [0xA5u8; 32];
        assert_eq!(unsafe { traject_edge_seed_entropy(seed.as_ptr(), seed.len()) }, 0);
        assert_eq!(unsafe { traject_edge_seed_entropy(ptr::null(), 32) }, -1);
        assert_eq!(unsafe { traject_edge_seed_entropy(seed.as_ptr(), 8) }, -1);

        let h = traject_edge_open();
        assert!(!h.is_null());
        assert_eq!(unsafe { traject_edge_is_encrypted(h) }, 0);
        assert_eq!(unsafe { traject_edge_is_encrypted(ptr::null_mut()) }, -1);

        // 2. Reject invalid hex length / non-hex chars
        assert_eq!(
            unsafe {
                traject_edge_set_encryption_key_hex(h, b"short".as_ptr() as *const c_char, 5)
            },
            -1
        );
        let bad_hex = "z".repeat(64);
        assert_eq!(
            unsafe {
                traject_edge_set_encryption_key_hex(
                    h,
                    bad_hex.as_ptr() as *const c_char,
                    bad_hex.len(),
                )
            },
            -1
        );
        assert_eq!(unsafe { traject_edge_is_encrypted(h) }, 0);

        // 3. Set valid 64-char hex key, ingest secret canary, export encrypted TEDE snapshot
        let key_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let wrong_hex = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
        assert_eq!(
            unsafe {
                traject_edge_set_encryption_key_hex(
                    h,
                    key_hex.as_ptr() as *const c_char,
                    key_hex.len(),
                )
            },
            0
        );
        assert_eq!(unsafe { traject_edge_is_encrypted(h) }, 1);

        let _ = call_op(
            h,
            r#"{"op":"remember","id":"m-cabi-enc","user_id":"alice","content":"CABI_CANARY_XCHACHA_SECRET_9001","valid_from_ms":100,"importance":0.9}"#,
        );

        let mut out_len: usize = 0;
        let snap_ptr = unsafe { traject_edge_save_bytes(h, &mut out_len) };
        assert!(!snap_ptr.is_null());
        assert!(out_len > 48);
        let snap_slice = unsafe { std::slice::from_raw_parts(snap_ptr, out_len) };
        assert_eq!(&snap_slice[0..4], b"TEDE");
        assert!(
            !snap_slice
                .windows(b"CABI_CANARY_XCHACHA_SECRET_9001".len())
                .any(|w| w == b"CABI_CANARY_XCHACHA_SECRET_9001")
        );

        // 4. Open without key & with wrong key -> FAIL CLOSED (NULL)
        assert!(unsafe { traject_edge_open_bytes(snap_ptr, out_len) }.is_null());
        assert!(
            unsafe { traject_edge_from_snapshot_with_key_hex(snap_ptr, out_len, ptr::null(), 0) }
                .is_null()
        );
        assert!(unsafe {
            traject_edge_from_snapshot_with_key_hex(
                snap_ptr,
                out_len,
                wrong_hex.as_ptr() as *const c_char,
                wrong_hex.len(),
            )
        }
        .is_null());

        // 5. Open with right key -> succeeds & restores memory
        let h_restored = unsafe {
            traject_edge_from_snapshot_with_key_hex(
                snap_ptr,
                out_len,
                key_hex.as_ptr() as *const c_char,
                key_hex.len(),
            )
        };
        assert!(!h_restored.is_null());
        assert_eq!(unsafe { traject_edge_is_encrypted(h_restored) }, 1);
        let rec = call_op(
            h_restored,
            r#"{"op":"recall_memory","user_id":"alice","query":"CABI_CANARY_XCHACHA_SECRET_9001","top_k":3}"#,
        );
        assert_eq!(rec.get("hits").unwrap().as_array().unwrap().len(), 1);

        // 6. Passphrase KDF C-ABI export (reject short salt, accept valid passphrase + salt)
        let pass = "cabi-strong-passphrase";
        let salt = b"cabi-salt-16byte";
        assert_eq!(
            unsafe {
                traject_edge_set_encryption_passphrase(
                    h_restored,
                    pass.as_ptr() as *const c_char,
                    pass.len(),
                    b"short".as_ptr(),
                    5,
                )
            },
            -1
        );
        assert_eq!(
            unsafe {
                traject_edge_set_encryption_passphrase(
                    h_restored,
                    pass.as_ptr() as *const c_char,
                    pass.len(),
                    salt.as_ptr(),
                    salt.len(),
                )
            },
            0
        );
        assert_eq!(unsafe { traject_edge_is_encrypted(h_restored) }, 1);

        unsafe {
            traject_edge_free_bytes(snap_ptr, out_len);
            traject_edge_close(h);
            traject_edge_close(h_restored);
        }
    }
}
