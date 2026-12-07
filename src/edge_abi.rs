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

use crate::codec::base64::{base64_decode, base64_decode_bounded, base64_encode};
use crate::codec::json::{self, JsonValue};
use crate::crypto::xchacha20;
use crate::edge::{
    frozen_clips_batch_to_json, inv_arg, j_bool, j_f64, j_int, j_ints, j_opt_s, j_str, j_str_arr,
    j_str_opt, j_str_req, j_strict_opt_i64, j_strict_opt_usize, j_u64, lock_poisoned, parse_hash32,
    parse_span_from_json, too_large, EdgeDedupStats, EdgeDistanceMetric, EdgeKvCacheStats,
    EdgeSearchHit, EdgeSpanMeta, EdgeStats, EdgeSyncDelta, TrajectEdgeDb, MAX_EDGE_SNAPSHOT_BYTES,
};
use crate::edge_compaction::EDGE_MAX_LEDGER_BYTES;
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
        return Err(inv_arg("input byte pointer is null"));
    }
    if len > isize::MAX as usize || len > max_len {
        return Err(too_large("input length exceeds FFI safety limit"));
    }
    if (ptr as usize).checked_add(len).is_none() {
        return Err(inv_arg("input pointer + length overflows address space"));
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
        Err(_) => {
            set_last_error("CString allocation failed");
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
            set_last_error("panic in FFI");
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
    // SAFETY: delegates directly to `traject_edge_from_snapshot_with_key_hex` with no key.
    unsafe { traject_edge_from_snapshot_with_key_hex(ptr, len, ptr::null(), 0) }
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
            set_last_error("panic in FFI");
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
    if key_hex_ptr.is_null() || key_hex_len != 64 {
        set_last_error("key_hex pointer is null or len != 64");
        return -1;
    }
    unsafe {
        run_tdb_rc_dyn(handle, &mut |db| {
            validate_ffi_byte_slice(key_hex_ptr as *const u8, key_hex_len, 64)?;
            let hex_slice = std::slice::from_raw_parts(key_hex_ptr as *const u8, key_hex_len);
            let mut key = xchacha20::parse_key_hex_32(hex_slice)?;
            db.set_encryption_key(key);
            xchacha20::zeroize_bytes(&mut key);
            Ok(0)
        })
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
    if pass_ptr.is_null() || pass_len == 0 || salt_ptr.is_null() || salt_len < 8 {
        set_last_error("invalid passphrase or salt");
        return -1;
    }
    unsafe {
        run_tdb_rc_dyn(handle, &mut |db| {
            let pass_str = ffi_utf8(pass_ptr, pass_len, 64 * 1024)?;
            validate_ffi_byte_slice(salt_ptr, salt_len, 64 * 1024)?;
            let salt_bytes = std::slice::from_raw_parts(salt_ptr, salt_len);
            db.set_encryption_passphrase(pass_str, salt_bytes)?;
            Ok(0)
        })
    }
}

/// Query whether XChaCha20-Poly1305 encryption is active on `handle`.
/// Returns `1` if encrypted, `0` if plaintext, or `-1` on invalid handle / error.
///
/// # Safety
/// `handle` must be a valid handle returned by `traject_edge_open*` (or NULL).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn traject_edge_is_encrypted(handle: *mut TrajectEdgeHandle) -> i32 {
    unsafe { run_tdb_rc_dyn(handle, &mut |db| Ok(i32::from(db.is_encrypted()))) }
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
            set_last_error("panic in FFI");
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
    if handle.is_null()
        || out_len.is_null()
        || (out_len as usize)
            .checked_add(std::mem::size_of::<usize>())
            .is_none()
    {
        set_last_error("handle or out_len pointer is null or overflows address space");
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
            .map_err(|_| lock_poisoned())?;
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
            set_last_error("panic in FFI");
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
                .map_err(|_| inv_arg("json input is not valid UTF-8"))?;
            Some(json::parse(req_str)?)
        } else {
            None
        };
        // SAFETY: `handle` is valid for the duration of the call.
        let h = unsafe { &*handle };
        let mut db = h
            .inner
            .lock()
            .map_err(|_| lock_poisoned())?;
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
            "panic in FFI",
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
            "panic in FFI",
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
            "panic in FFI",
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
            "panic in FFI",
            |db, val| build_delta_for_keys_json_from_val(db, val.unwrap()),
        )
    }
}

// ── Context-Compaction & Flight-Recorder C-ABI / WASM Exports (`tdb_edge_*`) ─────────────────────

#[inline(never)]
unsafe fn ffi_utf8<'a>(ptr: *const c_char, len: usize, max_len: usize) -> Result<&'a str> {
    if len == 0 {
        return Ok("");
    }
    validate_ffi_byte_slice(ptr as *const u8, len, max_len)?;
    // SAFETY: `validate_ffi_byte_slice` verified non-null, `len <= isize::MAX`, and non-overflowing range.
    let slice = unsafe { std::slice::from_raw_parts(ptr as *const u8, len) };
    std::str::from_utf8(slice)
        .map_err(|_| inv_arg("input is not valid UTF-8"))
}

#[inline(never)]
unsafe fn ffi_utf8_nonempty_owned(
    ptr: *const c_char,
    len: usize,
    max_len: usize,
) -> Result<String> {
    if ptr.is_null() || len == 0 {
        return Err(inv_arg("input pointer is null or empty"));
    }
    Ok(unsafe { ffi_utf8(ptr, len, max_len)? }.to_owned())
}

#[inline(never)]
fn ranges_overlap(a_start: usize, a_len: usize, b_start: usize, b_len: usize) -> bool {
    if a_len == 0 || b_len == 0 {
        return false;
    }
    let Some(a_end) = a_start.checked_add(a_len) else {
        return true;
    };
    let Some(b_end) = b_start.checked_add(b_len) else {
        return true;
    };
    a_start < b_end && b_start < a_end
}

#[inline(never)]
fn validate_out_slots(
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
    inputs: &[(*const u8, usize)],
) -> Result<()> {
    if out_ptr.is_null() || out_len.is_null() {
        return Err(inv_arg("out_ptr or out_len pointer is null"));
    }
    let p_addr = out_ptr as usize;
    let l_addr = out_len as usize;
    let ptr_sz = std::mem::size_of::<*mut u8>();
    let len_sz = std::mem::size_of::<usize>();
    if p_addr.checked_add(ptr_sz).is_none() || l_addr.checked_add(len_sz).is_none() {
        return Err(inv_arg("out_ptr or out_len overflows address space"));
    }
    if p_addr.abs_diff(l_addr) < ptr_sz.max(len_sz)
        || ranges_overlap(p_addr, ptr_sz, l_addr, len_sz)
    {
        return Err(inv_arg("out_ptr and out_len must not alias or overlap"));
    }
    for &(in_ptr, in_len) in inputs {
        if in_len > 0 && !in_ptr.is_null() {
            let in_addr = in_ptr as usize;
            if ranges_overlap(in_addr, in_len, p_addr, ptr_sz)
                || ranges_overlap(in_addr, in_len, l_addr, len_sz)
            {
                return Err(inv_arg("input buffer must not overlap out_ptr or out_len"));
            }
        }
    }
    Ok(())
}

#[inline(never)]
unsafe fn init_out_buf(out_ptr: *mut *mut u8, out_len: *mut usize) -> Result<()> {
    validate_out_slots(out_ptr, out_len, &[])?;
    // SAFETY: `validate_out_slots` verified non-null, non-overflowing, non-overlapping pointers;
    // unaligned writes prevent misaligned-pointer UB.
    unsafe {
        ptr::write_unaligned(out_ptr, ptr::null_mut());
        ptr::write_unaligned(out_len, 0);
    }
    Ok(())
}

#[inline(never)]
unsafe fn write_out_json_buf(
    json_str: String,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> Result<()> {
    let bytes = json_str.as_bytes();
    let len = bytes.len();
    let buf = alloc_raw(len);
    if len > 0 && buf.is_null() {
        return Err(DbError::Io(std::io::Error::other(
            "out of memory allocating JSON response buffer",
        )));
    }
    if len > 0 {
        // SAFETY: `buf` is freshly allocated for `len` bytes and does not overlap `bytes`.
        unsafe {
            ptr::copy_nonoverlapping(bytes.as_ptr(), buf, len);
        }
    }
    // SAFETY: caller passed valid writable non-overlapping `out_ptr` and `out_len` pointers.
    unsafe {
        ptr::write_unaligned(out_ptr, buf);
        ptr::write_unaligned(out_len, len);
    }
    Ok(())
}

#[inline(never)]
unsafe fn run_tdb_rc_dyn(
    handle: *mut TrajectEdgeHandle,
    f: &mut dyn FnMut(&mut TrajectEdgeDb) -> Result<i32>,
) -> i32 {
    clear_last_error();
    if handle.is_null() {
        set_last_error("handle pointer is null");
        return -1;
    }
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<i32> {
        // SAFETY: `handle` is non-null and valid for the duration of the call.
        let h = unsafe { &*handle };
        let mut db = h.inner.lock().map_err(|_| lock_poisoned())?;
        f(&mut db)
    }));
    match res {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => {
            set_last_error(e.to_string());
            -1
        }
        Err(_) => {
            set_last_error("panic in FFI");
            -1
        }
    }
}

#[inline(never)]
fn set_err_rc(e: impl ToString) -> i32 {
    set_last_error(e.to_string());
    -1
}

#[inline(never)]
unsafe fn run_tdb_str_in_out(
    handle: *mut TrajectEdgeHandle,
    in_ptr: *const c_char,
    in_len: usize,
    max_in_len: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
    f: fn(&mut TrajectEdgeDb, &str) -> Result<String>,
) -> i32 {
    clear_last_error();
    if let Err(e) = validate_out_slots(out_ptr, out_len, &[(in_ptr as *const u8, in_len)]) {
        return set_err_rc(e);
    }
    // Read & copy input BEFORE zeroing output slots so inputs can never be clobbered.
    let input_res = unsafe { ffi_utf8_nonempty_owned(in_ptr, in_len, max_in_len) };
    if let Err(e) = unsafe { init_out_buf(out_ptr, out_len) } {
        return set_err_rc(e);
    }
    let input = match input_res {
        Ok(s) => s,
        Err(e) => return set_err_rc(e),
    };
    unsafe {
        run_tdb_rc_dyn(handle, &mut |db| {
            let out_json = f(db, &input)?;
            write_out_json_buf(out_json, out_ptr, out_len)?;
            Ok(0)
        })
    }
}

/// Record a context-compaction turn, edge, or head from UTF-8 JSON.
/// Writes a newly allocated UTF-8 JSON buffer to `*out_ptr` / `*out_len`.
/// Caller MUST free `*out_ptr` via `traject_edge_free_bytes(*out_ptr, *out_len)`.
/// Returns `0` on success, `-1` on error.
///
/// # Safety
/// `handle` must be valid, `req_ptr` readable for `req_len` bytes, and `out_ptr`/`out_len` writable
/// and non-overlapping with each other and `req_ptr`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tdb_edge_compaction_record_json(
    handle: *mut TrajectEdgeHandle,
    req_ptr: *const c_char,
    req_len: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    unsafe {
        run_tdb_str_in_out(
            handle,
            req_ptr,
            req_len,
            MAX_EDGE_SNAPSHOT_BYTES,
            out_ptr,
            out_len,
            |db, req| db.record_compaction_json(req),
        )
    }
}

/// Rehydrate a compacted trace in `"exact_llm"`, `"full_lossless"`, or `"at_turn:<n>"` mode.
/// Writes a newly allocated UTF-8 JSON buffer to `*out_ptr` / `*out_len`.
/// Caller MUST free `*out_ptr` via `traject_edge_free_bytes(*out_ptr, *out_len)`.
/// Returns `0` on success, `-1` on error.
///
/// # Safety
/// `handle` must be valid, `trace_ptr`/`mode_ptr` readable for their lengths, and `out_ptr`/`out_len`
/// writable and non-overlapping with each other and input slices.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tdb_edge_compaction_rehydrate_json(
    handle: *mut TrajectEdgeHandle,
    trace_ptr: *const c_char,
    trace_len: usize,
    mode_ptr: *const c_char,
    mode_len: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    clear_last_error();
    if let Err(e) = validate_out_slots(
        out_ptr,
        out_len,
        &[
            (trace_ptr as *const u8, trace_len),
            (mode_ptr as *const u8, mode_len),
        ],
    ) {
        return set_err_rc(e);
    }
    let inputs_res: Result<(String, String)> = (|| {
        let trace_id = unsafe { ffi_utf8_nonempty_owned(trace_ptr, trace_len, 65_536)? };
        let mode = unsafe { ffi_utf8_nonempty_owned(mode_ptr, mode_len, 256)? };
        Ok((trace_id, mode))
    })();
    if let Err(e) = unsafe { init_out_buf(out_ptr, out_len) } {
        return set_err_rc(e);
    }
    let (trace_id, mode) = match inputs_res {
        Ok(pair) => pair,
        Err(e) => return set_err_rc(e),
    };
    unsafe {
        run_tdb_rc_dyn(handle, &mut |db| {
            let out_json = db.rehydrate_compaction_json(&trace_id, &mode)?;
            write_out_json_buf(out_json, out_ptr, out_len)?;
            Ok(0)
        })
    }
}

/// Analyze dropped-entity / fact recall forensics across all compaction boundaries of `trace_id`.
/// Writes a newly allocated UTF-8 JSON report buffer to `*out_ptr` / `*out_len`.
/// Caller MUST free `*out_ptr` via `traject_edge_free_bytes(*out_ptr, *out_len)`.
/// Returns `0` on success, `-1` on error.
///
/// # Safety
/// `handle` must be valid, `trace_ptr` readable for `trace_len` bytes (`1..=65536`), and
/// `out_ptr`/`out_len` writable and non-overlapping.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tdb_edge_compaction_analyze_json(
    handle: *mut TrajectEdgeHandle,
    trace_ptr: *const c_char,
    trace_len: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    unsafe {
        run_tdb_str_in_out(
            handle,
            trace_ptr,
            trace_len,
            65_536,
            out_ptr,
            out_len,
            |db, tid| db.analyze_compaction_json(tid),
        )
    }
}

/// Hot-deploy a versioned, BLAKE3-verified fleet shadow-mode trigger policy JSON onto `handle`.
/// Returns `0` on success, `-1` on error.
///
/// # Safety
/// `handle` must be valid and `policy_ptr` readable for `policy_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tdb_edge_flight_deploy_policy_json(
    handle: *mut TrajectEdgeHandle,
    policy_ptr: *const c_char,
    policy_len: usize,
) -> i32 {
    if policy_ptr.is_null() || policy_len == 0 {
        set_last_error("policy_ptr is null or empty");
        return -1;
    }
    unsafe {
        run_tdb_rc_dyn(handle, &mut |db| {
            let policy_json = ffi_utf8(policy_ptr, policy_len, 4 * 1024 * 1024)?;
            let _ = db.deploy_flight_trigger_policy_json(policy_json)?;
            Ok(0)
        })
    }
}

/// Ingest a multimodal telemetry frame JSON into the bounded flight-recorder ring buffer and
/// evaluate active fleet trigger rules inline.
/// Writes newly allocated UTF-8 JSON (triggered events + ring telemetry) to `*out_ptr` / `*out_len`.
/// Caller MUST free `*out_ptr` via `traject_edge_free_bytes(*out_ptr, *out_len)`.
/// Returns `0` on success, `-1` on error.
///
/// # Safety
/// `handle` must be valid, `frame_ptr` readable for `frame_len` bytes, and `out_ptr`/`out_len`
/// writable and non-overlapping.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tdb_edge_flight_ingest_frame_json(
    handle: *mut TrajectEdgeHandle,
    frame_ptr: *const c_char,
    frame_len: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    unsafe {
        run_tdb_str_in_out(
            handle,
            frame_ptr,
            frame_len,
            MAX_EDGE_SNAPSHOT_BYTES,
            out_ptr,
            out_len,
            |db, fj| db.flight_ingest_frame_json(fj),
        )
    }
}

/// Drain a byte-budgeted priority batch of sealed `TDFR` v1 clip bundles (base64 + metadata).
/// Writes newly allocated UTF-8 JSON batch to `*out_ptr` / `*out_len`.
/// If allocating/writing the output buffer fails (e.g. OOM), every drained clip is automatically
/// re-enqueued via `nack_upload` so P0 safety clips are never lost.
/// Caller MUST free `*out_ptr` via `traject_edge_free_bytes(*out_ptr, *out_len)`.
/// Returns `0` on success, `-1` on error.
///
/// # Safety
/// `handle` must be valid and `out_ptr`/`out_len` must be valid writable non-overlapping pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tdb_edge_flight_drain_clips_json(
    handle: *mut TrajectEdgeHandle,
    max_bytes: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    clear_last_error();
    if let Err(e) = unsafe { init_out_buf(out_ptr, out_len) } {
        set_last_error(e.to_string());
        return -1;
    }
    unsafe {
        run_tdb_rc_dyn(handle, &mut |db| {
            let clips = db.flight_recorder_mut().drain_upload_batch(max_bytes);
            let out_json = frozen_clips_batch_to_json(&clips).to_canonical_string();
            if let Err(e) = write_out_json_buf(out_json, out_ptr, out_len) {
                for clip in clips {
                    let _ = db.flight_recorder_mut().nack_upload(clip);
                }
                return Err(e);
            }
            Ok(0)
        })
    }
}

#[inline(never)]
unsafe fn run_tdb_clip_id_op(
    handle: *mut TrajectEdgeHandle,
    clip_id_ptr: *const c_char,
    clip_id_len: usize,
    f: fn(&mut TrajectEdgeDb, &str) -> Result<bool>,
) -> i32 {
    if clip_id_ptr.is_null() || clip_id_len != 64 {
        set_last_error("clip_id pointer is null or clip_id_len != 64");
        return -1;
    }
    unsafe {
        run_tdb_rc_dyn(handle, &mut |db| {
            let hex = ffi_utf8(clip_id_ptr, clip_id_len, 64)?;
            Ok(i32::from(f(db, hex)?))
        })
    }
}

/// Idempotently acknowledge durable cloud upload of a `TDFR` clip by 64-char hex BLAKE3 `clip_id`.
/// Returns `1` if newly acknowledged, `0` if already acknowledged / unknown, or `-1` on error.
///
/// # Safety
/// `handle` must be valid and `clip_id_ptr` readable for `clip_id_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tdb_edge_flight_ack_clip(
    handle: *mut TrajectEdgeHandle,
    clip_id_ptr: *const c_char,
    clip_id_len: usize,
) -> i32 {
    unsafe { run_tdb_clip_id_op(handle, clip_id_ptr, clip_id_len, TrajectEdgeDb::flight_ack_clip) }
}

/// Re-enqueue a previously drained in-flight `TDFR` clip by 64-char hex BLAKE3 `clip_id` after
/// a transient network / LTE failure.
/// Returns `1` if re-enqueued, `0` if not found / already acked, or `-1` on error.
///
/// # Safety
/// `handle` must be valid and `clip_id_ptr` readable for `clip_id_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tdb_edge_flight_nack_clip(
    handle: *mut TrajectEdgeHandle,
    clip_id_ptr: *const c_char,
    clip_id_len: usize,
) -> i32 {
    unsafe { run_tdb_clip_id_op(handle, clip_id_ptr, clip_id_len, TrajectEdgeDb::flight_nack_clip) }
}

#[inline(never)]
fn prolly_children_json_from_val(db: &TrajectEdgeDb, val: &JsonValue) -> Result<JsonValue> {
    let arr = val
        .as_array()
        .or_else(|| val.get("parent_hashes").and_then(JsonValue::as_array))
        .or_else(|| val.get("hashes").and_then(JsonValue::as_array))
        .ok_or_else(|| {
            inv_arg("expected JSON array of hex hashes or object with 'parent_hashes'/'hashes'")
        })?;
    if arr.len() > 4096 {
        return Err(too_large("prolly parent_hashes request exceeds safety limit"));
    }
    let mut hashes = Vec::with_capacity(arr.len().min(256));
    for item in arr {
        let s = item
            .as_str()
            .ok_or_else(|| inv_arg("prolly hash entry must be a string"))?;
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
            inv_arg("expected JSON array of keys or object with 'needed_keys'/'keys'")
        })?;
    if arr.len() > 100_000 {
        return Err(too_large("needed_keys request exceeds safety limit"));
    }
    let mut keys = Vec::with_capacity(arr.len().min(4096));
    for item in arr {
        let s = item
            .as_str()
            .ok_or_else(|| inv_arg("prolly key entry must be a string"))?;
        keys.push(s.to_string());
    }
    Ok(db.build_sync_delta_for_keys(&keys).to_json())
}

// ── JSON Op Dispatcher ───────────────────────────────────────────────────────────────────────────

#[inline(never)]
fn ok_json() -> JsonValue {
    let mut m = BTreeMap::new();
    j_bool(&mut m, "ok", true);
    JsonValue::Object(m)
}

pub(crate) fn dispatch_json_op(db: &mut TrajectEdgeDb, req: &JsonValue) -> Result<JsonValue> {
    let obj = req
        .as_object()
        .ok_or_else(|| inv_arg("request must be a JSON object"))?;
    let op = obj
        .get("op")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| inv_arg("missing string field 'op'"))?;

    match op {
        "ingest_span" => {
            let span_val = obj.get("span").unwrap_or(req);
            let span = parse_span_from_json(span_val)?;
            db.ingest_span(span)?;
            let mut m = BTreeMap::new();
            j_bool(&mut m, "ok", true);
            j_int(&mut m, "spans", db.stats().spans as i64);
            Ok(JsonValue::Object(m))
        }
        "ingest_messages" => {
            let trace_id = j_str_opt(req, "trace_id").unwrap_or("");
            let msgs_arr = obj
                .get("messages")
                .and_then(JsonValue::as_array)
                .ok_or_else(|| inv_arg("missing array 'messages'"))?;
            let mut role_contents = Vec::with_capacity(msgs_arr.len());
            for item in msgs_arr {
                if item.as_object().is_some() {
                    role_contents.push((
                        j_str_opt(item, "role").unwrap_or("user").to_string(),
                        j_str_opt(item, "content").unwrap_or("").to_string(),
                    ));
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
                span_id: j_opt_s(req, "span_id"),
                parent_span_id: j_opt_s(req, "parent_span_id"),
                name: j_opt_s(req, "name"),
                kind: j_opt_s(req, "kind"),
                model: j_opt_s(req, "model"),
                tool_name: j_opt_s(req, "tool_name"),
                tool_args: j_opt_s(req, "tool_args"),
                tool_result: j_opt_s(req, "tool_result"),
                status: j_opt_s(req, "status"),
                error_message: j_opt_s(req, "error_message"),
                timestamp_ms: j_u64(req, "timestamp_ms"),
                latency_ms: obj.get("latency_ms").and_then(JsonValue::as_f64).unwrap_or(0.0),
                input_tokens: j_u64(req, "input_tokens"),
                output_tokens: j_u64(req, "output_tokens"),
                cost_usd: obj.get("cost_usd").and_then(JsonValue::as_f64).unwrap_or(0.0),
                output_text: j_opt_s(req, "output_text"),
                attrs: obj
                    .get("attrs")
                    .and_then(JsonValue::as_object)
                    .cloned()
                    .unwrap_or_default(),
            };
            let res = db.ingest_messages(trace_id, &role_contents, meta);
            let mut m = BTreeMap::new();
            j_str(&mut m, "span_id", &res.span_id);
            j_str(&mut m, "trace_id", &res.trace_id);
            j_str(&mut m, "head_hash", &res.head_hash);
            j_ints(
                &mut m,
                &[
                    ("total_turns", res.total_turns as i64),
                    ("reused_prefix_turns", res.reused_prefix_turns as i64),
                    ("new_nodes", res.new_nodes as i64),
                    ("logical_bytes", res.logical_bytes as i64),
                    ("physical_bytes_added", res.physical_bytes_added as i64),
                ],
            );
            j_f64(&mut m, "kv_cache_reuse_ratio", res.kv_cache_reuse_ratio);
            Ok(JsonValue::Object(m))
        }
        "reconstruct_conversation" => {
            let msgs = db.reconstruct_conversation(j_str_req(req, "head_hash")?)?;
            let mut arr = Vec::with_capacity(msgs.len());
            for (role, content) in msgs {
                let mut o = BTreeMap::new();
                j_str(&mut o, "role", &role);
                j_str(&mut o, "content", &content);
                arr.push(JsonValue::Object(o));
            }
            let mut m = BTreeMap::new();
            m.insert("messages".into(), JsonValue::Array(arr));
            Ok(JsonValue::Object(m))
        }
        "put_blob" | "put_frame" => {
            let bytes = if op == "put_blob" {
                if let Some(b64) = j_str_opt(req, "data_b64") {
                    base64_decode(b64)?
                } else if let Some(txt) = j_str_opt(req, "text") {
                    txt.as_bytes().to_vec()
                } else {
                    return Err(inv_arg("put_blob requires 'data_b64' or 'text'"));
                }
            } else {
                base64_decode(j_str_req(req, "data_b64")?)?
            };
            let len = bytes.len();
            let hash = if op == "put_blob" {
                db.put_blob(&bytes)
            } else {
                db.put_frame(
                    &bytes,
                    j_str_opt(req, "prev_frame_hash"),
                    j_u64(req, "width") as u32,
                    j_u64(req, "height") as u32,
                    j_str_opt(req, "format").unwrap_or("rgba8"),
                )?
            };
            let mut m = BTreeMap::new();
            j_str(&mut m, "hash", &hash);
            j_int(&mut m, "bytes", len as i64);
            Ok(JsonValue::Object(m))
        }
        "get_blob" | "get_frame" => {
            let hash = j_str_req(req, "hash")?;
            let bytes = if op == "get_blob" {
                db.get_blob(hash)?
            } else {
                db.get_frame(hash)?
            };
            let mut m = BTreeMap::new();
            j_str(&mut m, "hash", hash);
            j_int(&mut m, "bytes", bytes.len() as i64);
            j_str(&mut m, "data_b64", &base64_encode(&bytes));
            Ok(JsonValue::Object(m))
        }
        "upsert_vector" => {
            let vector = parse_f32_vec(obj.get("vector"), "vector")?;
            let metadata = obj
                .get("metadata")
                .and_then(JsonValue::as_object)
                .cloned()
                .unwrap_or_default();
            db.upsert_vector(
                j_str_req(req, "id")?,
                j_str_opt(req, "namespace").unwrap_or("default"),
                &vector,
                j_str_opt(req, "text"),
                metadata,
            )?;
            Ok(ok_json())
        }
        "search_vectors" | "search_vectors_rabitq4" => {
            let vector = parse_f32_vec(obj.get("vector"), "vector")?;
            let namespace = j_str_opt(req, "namespace");
            let top_k = obj.get("top_k").and_then(JsonValue::as_u64).unwrap_or(10) as usize;
            let metric = j_str_opt(req, "metric")
                .map(EdgeDistanceMetric::parse)
                .unwrap_or_default();
            let hits = if op == "search_vectors_rabitq4" {
                db.search_vectors_rabitq4_with_metric(&vector, namespace, top_k, metric)
            } else {
                db.search_vectors_with_metric(&vector, namespace, top_k, metric)
            };
            Ok(hits_to_json(hits))
        }
        "search_text" => {
            let top_k = obj.get("top_k").and_then(JsonValue::as_u64).unwrap_or(10) as usize;
            Ok(hits_to_json(db.search_text(
                j_str_opt(req, "query").unwrap_or(""),
                j_str_opt(req, "namespace"),
                top_k,
            )))
        }
        "hybrid_search" => {
            let vector = match obj.get("vector") {
                Some(v) if !matches!(v, JsonValue::Null) => Some(parse_f32_vec(Some(v), "vector")?),
                _ => None,
            };
            let top_k = obj.get("top_k").and_then(JsonValue::as_u64).unwrap_or(10) as usize;
            Ok(hits_to_json(db.hybrid_search(
                j_str_opt(req, "query").unwrap_or(""),
                vector.as_deref(),
                j_str_opt(req, "namespace"),
                top_k,
            )))
        }
        "remember" => {
            let embedding = match obj.get("embedding") {
                Some(v) if !matches!(v, JsonValue::Null) => {
                    Some(parse_f32_vec(Some(v), "embedding")?)
                }
                _ => None,
            };
            let importance = obj.get("importance").and_then(JsonValue::as_f64).unwrap_or(0.5) as f32;
            db.remember(
                j_str_req(req, "id")?,
                j_str_req(req, "user_id")?,
                j_str_req(req, "content")?,
                embedding,
                j_u64(req, "valid_from_ms"),
                importance,
            )?;
            Ok(ok_json())
        }
        "recall_memory" => {
            let vector = match obj.get("vector") {
                Some(v) if !matches!(v, JsonValue::Null) => Some(parse_f32_vec(Some(v), "vector")?),
                _ => None,
            };
            let as_of_ms = obj.get("as_of_ms").and_then(JsonValue::as_u64);
            let top_k = obj.get("top_k").and_then(JsonValue::as_u64).unwrap_or(5) as usize;
            let hits = db.recall_memory(
                j_str_req(req, "user_id")?,
                j_str_opt(req, "query").unwrap_or(""),
                vector.as_deref(),
                as_of_ms,
                top_k,
            );
            let mut arr = Vec::with_capacity(hits.len());
            for h in hits {
                let mut o = BTreeMap::new();
                j_str(&mut o, "id", &h.id);
                j_str(&mut o, "user_id", &h.user_id);
                j_str(&mut o, "content", &h.content);
                j_f64(&mut o, "score", h.score);
                j_int(&mut o, "valid_from_ms", h.valid_from_ms as i64);
                o.insert(
                    "valid_until_ms".into(),
                    h.valid_until_ms
                        .map(|v| JsonValue::Int(v as i64))
                        .unwrap_or(JsonValue::Null),
                );
                j_f64(&mut o, "importance", h.importance as f64);
                let mut nbrs = Vec::with_capacity(h.neighbors.len());
                for n in h.neighbors {
                    let mut no = BTreeMap::new();
                    j_str(&mut no, "relation", &n.relation);
                    j_str(&mut no, "direction", &n.direction);
                    j_str(&mut no, "target_id", &n.target_id);
                    no.insert(
                        "target_content".into(),
                        n.target_content.map_or(JsonValue::Null, JsonValue::String),
                    );
                    nbrs.push(JsonValue::Object(no));
                }
                o.insert("neighbors".into(), JsonValue::Array(nbrs));
                arr.push(JsonValue::Object(o));
            }
            let mut m = BTreeMap::new();
            m.insert("hits".into(), JsonValue::Array(arr));
            Ok(JsonValue::Object(m))
        }
        "invalidate_memory" => {
            let invalidated = db.invalidate_memory(j_str_req(req, "id")?, j_u64(req, "invalid_at_ms"));
            let mut m = BTreeMap::new();
            j_bool(&mut m, "ok", true);
            j_bool(&mut m, "invalidated", invalidated);
            Ok(JsonValue::Object(m))
        }
        "add_memory_edge" => {
            db.add_memory_edge(
                j_str_req(req, "from_id")?,
                j_str_req(req, "relation")?,
                j_str_req(req, "to_id")?,
            );
            Ok(ok_json())
        }
        "ingest_sensor_frame" => {
            let values = parse_f32_vec(obj.get("values"), "values")?;
            db.ingest_sensor_frame(
                j_str_opt(req, "episode_id").unwrap_or("default"),
                j_u64(req, "timestamp_ms"),
                j_str_opt(req, "modality").unwrap_or("imu"),
                values,
            );
            Ok(ok_json())
        }
        "get_sensor_frames" => {
            let frames = db.get_sensor_frames(
                j_str_opt(req, "episode_id"),
                j_str_opt(req, "modality"),
            )?;
            let mut arr = Vec::with_capacity(frames.len());
            for f in frames {
                let mut o = BTreeMap::new();
                j_str(&mut o, "episode_id", &f.episode_id);
                j_int(&mut o, "timestamp_ms", f.timestamp_ms as i64);
                j_str(&mut o, "modality", &f.modality);
                let mut vs = Vec::with_capacity(f.values.len());
                for v in f.values {
                    vs.push(JsonValue::Float(v as f64));
                }
                o.insert("values".into(), JsonValue::Array(vs));
                arr.push(JsonValue::Object(o));
            }
            let mut m = BTreeMap::new();
            m.insert("frames".into(), JsonValue::Array(arr));
            Ok(JsonValue::Object(m))
        }
        "match_trajectory" => {
            let traces = db.match_trajectory(j_str_req(req, "pattern")?);
            let mut m = BTreeMap::new();
            m.insert("traces".into(), j_str_arr(&traces));
            Ok(JsonValue::Object(m))
        }
        "detect_agent_loops" => {
            let min_repeats = obj.get("min_repeats").and_then(JsonValue::as_u64).unwrap_or(3) as usize;
            let loops = db.detect_agent_loops(min_repeats);
            let mut arr = Vec::with_capacity(loops.len());
            for lp in loops {
                let mut o = BTreeMap::new();
                j_str(&mut o, "trace_id", &lp.trace_id);
                j_str(&mut o, "step_signature", &lp.step_signature);
                j_int(&mut o, "repeat_count", lp.repeat_count as i64);
                j_int(&mut o, "start_index", lp.start_index as i64);
                o.insert("span_ids".into(), j_str_arr(&lp.span_ids));
                arr.push(JsonValue::Object(o));
            }
            let mut m = BTreeMap::new();
            m.insert("loops".into(), JsonValue::Array(arr));
            Ok(JsonValue::Object(m))
        }
        "kv_cache_stats" => Ok(kv_cache_stats_to_json(&db.kv_cache_stats())),
        "dedup_stats" => Ok(dedup_stats_to_json(&db.dedup_stats())),
        "query_sql" => {
            let qr = db.query_sql(j_str_req(req, "sql")?)?;
            let row_count = qr.rows.len();
            let mut m = BTreeMap::new();
            m.insert("columns".into(), j_str_arr(&qr.columns));
            m.insert(
                "rows".into(),
                JsonValue::Array(qr.rows.into_iter().map(JsonValue::Array).collect()),
            );
            j_int(&mut m, "row_count", row_count as i64);
            Ok(JsonValue::Object(m))
        }
        "export_ndjson" => {
            let mut m = BTreeMap::new();
            j_str(&mut m, "ndjson", &db.export_spans_ndjson());
            Ok(JsonValue::Object(m))
        }
        "import_ndjson" => {
            let imported = db.import_spans_ndjson(j_str_req(req, "ndjson")?)?;
            let mut m = BTreeMap::new();
            j_int(&mut m, "imported", imported as i64);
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
            j_int(&mut m, "bytes", wal.len() as i64);
            j_str(&mut m, "data_b64", &base64_encode(&wal));
            m.insert("wal_stats".into(), db.wal_stats().to_json());
            Ok(JsonValue::Object(m))
        }
        "apply_wal_bytes" => {
            let bytes = base64_decode_bounded(j_str_req(req, "data_b64")?, MAX_EDGE_SNAPSHOT_BYTES)?;
            Ok(db.apply_wal_bytes(&bytes)?.to_json())
        }
        "checkpoint" => Ok(db.checkpoint()?.to_json()),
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
            Ok(db
                .build_sync_delta(&known, j_u64(req, "since_span_count") as usize)
                .to_json())
        }
        "apply_sync_delta" => {
            let delta = EdgeSyncDelta::from_json(obj.get("delta").unwrap_or(req))?;
            Ok(db.apply_sync_delta(&delta)?.to_json())
        }
        "prolly_sync_summary" => Ok(db.prolly_sync_summary().to_json()),
        "prolly_children_for_hashes" => prolly_children_json_from_val(db, req),
        "build_sync_delta_for_keys" => build_delta_for_keys_json_from_val(db, req),
        #[cfg(not(target_arch = "wasm32"))]
        "open_persistent" => {
            let path = obj
                .get("path")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| inv_arg("missing 'path'"))?;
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
                .ok_or_else(|| inv_arg("missing 'path'"))?;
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
                .ok_or_else(|| inv_arg("missing 'path'"))?;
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
        _ => dispatch_v190_op(db, op, req, obj),
    }
}

#[inline(never)]
fn dispatch_v190_op(
    db: &mut TrajectEdgeDb,
    op: &str,
    req: &JsonValue,
    obj: &BTreeMap<String, JsonValue>,
) -> Result<JsonValue> {
    match op {
        "compaction_record" => db.record_compaction_val(obj.get("record").unwrap_or(req)),
        "compaction_rehydrate" => {
            let trace_id = j_str_req(req, "trace_id")?;
            let mode = j_str_opt(req, "mode").unwrap_or("full_lossless");
            if let Some(tenant_id) = j_str_opt(req, "tenant_id") {
                db.rehydrate_compaction_for_tenant_val(trace_id, tenant_id, mode)
            } else {
                db.rehydrate_compaction_val(trace_id, mode)
            }
        }
        "compaction_analyze" => {
            let trace_id = j_str_req(req, "trace_id")?;
            if let Some(tenant_id) = j_str_opt(req, "tenant_id") {
                db.analyze_compaction_for_tenant_val(trace_id, tenant_id)
            } else {
                db.analyze_compaction_val(trace_id)
            }
        }
        "compaction_prolly_summary" => Ok(db.compaction_prolly_summary().to_json()),
        "compaction_export_delta" => {
            let delta = db.export_compaction_sync_delta()?;
            let mut m = BTreeMap::new();
            j_int(&mut m, "bytes", delta.len() as i64);
            j_str(&mut m, "data_b64", &base64_encode(&delta));
            j_str(
                &mut m,
                "prolly_root_hash",
                &crate::codec::base64::hex_encode(&db.compaction_prolly_root_hash()),
            );
            Ok(JsonValue::Object(m))
        }
        "compaction_apply_delta" => {
            let decoded =
                base64_decode_bounded(j_str_req(req, "data_b64")?, EDGE_MAX_LEDGER_BYTES)?;
            let merged = db.apply_compaction_sync_delta(&decoded)?;
            let mut m = BTreeMap::new();
            j_bool(&mut m, "ok", true);
            j_int(&mut m, "merged_items", merged as i64);
            j_str(
                &mut m,
                "prolly_root_hash",
                &crate::codec::base64::hex_encode(&db.compaction_prolly_root_hash()),
            );
            Ok(JsonValue::Object(m))
        }
        "flight_configure" => {
            let max_ring_bytes = j_strict_opt_usize(req, "max_ring_bytes")?
                .unwrap_or(db.flight_recorder().config().max_ring_bytes);
            let max_ring_duration_ms = j_strict_opt_i64(req, "max_ring_duration_ms")?
                .unwrap_or(db.flight_recorder().config().max_ring_duration_ms);
            db.configure_flight_recorder(max_ring_bytes, max_ring_duration_ms)?;
            Ok(db.flight_recorder_stats_val())
        }
        "flight_deploy_policy" => {
            db.deploy_flight_trigger_policy_val(obj.get("policy").unwrap_or(req))
        }
        "flight_ingest_frame" => db.flight_ingest_frame_val(obj.get("frame").unwrap_or(req)),
        "flight_drain_clips" => {
            let max_bytes = j_strict_opt_usize(req, "max_bytes")?.unwrap_or(1024 * 1024);
            Ok(db.flight_drain_upload_batch_val(max_bytes))
        }
        "flight_ack_clip" | "flight_nack_clip" => {
            let clip_id = j_str_req(req, "clip_id")?;
            let is_ack = op == "flight_ack_clip";
            let ok_flag = if is_ack {
                db.flight_ack_clip(clip_id)?
            } else {
                db.flight_nack_clip(clip_id)?
            };
            let mut m = BTreeMap::new();
            j_bool(&mut m, "ok", true);
            j_bool(&mut m, if is_ack { "acked" } else { "re_enqueued" }, ok_flag);
            j_str(&mut m, "clip_id", clip_id);
            Ok(JsonValue::Object(m))
        }
        "flight_flush_clips" => {
            let flushed = db.flight_flush_clips()?;
            let mut m = BTreeMap::new();
            j_bool(&mut m, "ok", true);
            j_int(&mut m, "flushed_clips", flushed as i64);
            Ok(JsonValue::Object(m))
        }
        "flight_stats" => Ok(db.flight_recorder_stats_val()),
        _ => Err(inv_arg("unsupported traject_edge op")),
    }
}

fn parse_f32_vec(val: Option<&JsonValue>, _field: &str) -> Result<Vec<f32>> {
    let arr = val
        .and_then(JsonValue::as_array)
        .ok_or_else(|| inv_arg("missing f32 array"))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let f = item
            .as_f64()
            .ok_or_else(|| inv_arg("non-numeric element in f32 array"))?;
        out.push(f as f32);
    }
    Ok(out)
}

#[inline(never)]
fn hits_to_json(hits: Vec<EdgeSearchHit>) -> JsonValue {
    let mut arr = Vec::with_capacity(hits.len());
    for h in hits {
        let mut o = BTreeMap::new();
        j_str(&mut o, "id", &h.id);
        j_str(&mut o, "kind", &h.kind);
        j_str(&mut o, "namespace", &h.namespace);
        j_f64(&mut o, "score", h.score);
        o.insert("text".into(), h.text.map_or(JsonValue::Null, JsonValue::String));
        o.insert("metadata".into(), JsonValue::Object(h.metadata));
        arr.push(JsonValue::Object(o));
    }
    let mut m = BTreeMap::new();
    m.insert("hits".into(), JsonValue::Array(arr));
    JsonValue::Object(m)
}

#[inline(never)]
pub fn kv_cache_stats_to_json(kv: &EdgeKvCacheStats) -> JsonValue {
    let mut m = BTreeMap::new();
    j_ints(
        &mut m,
        &[
            ("total_conversations", kv.total_conversations as i64),
            ("total_merkle_nodes", kv.total_merkle_nodes as i64),
            ("total_logical_bytes", kv.total_logical_bytes as i64),
            ("total_physical_bytes", kv.total_physical_bytes as i64),
            ("total_turns_ingested", kv.total_turns_ingested as i64),
            ("reused_prefix_turns", kv.reused_prefix_turns as i64),
        ],
    );
    j_f64(&mut m, "compression_dedup_ratio", kv.compression_dedup_ratio);
    j_f64(&mut m, "kv_cache_reuse_ratio", kv.kv_cache_reuse_ratio);
    let mut cliffs = Vec::with_capacity(kv.cache_bust_cliffs.len());
    for c in &kv.cache_bust_cliffs {
        let mut co = BTreeMap::new();
        j_str(&mut co, "trace_id", &c.trace_id);
        j_str(&mut co, "span_id", &c.span_id);
        j_ints(
            &mut co,
            &[
                ("turn_index", c.turn_index as i64),
                ("total_turns", c.total_turns as i64),
                ("busted_tokens_est", c.busted_tokens_est as i64),
            ],
        );
        j_f64(&mut co, "previous_reuse_ratio", c.previous_reuse_ratio);
        j_f64(&mut co, "current_reuse_ratio", c.current_reuse_ratio);
        cliffs.push(JsonValue::Object(co));
    }
    m.insert("cache_bust_cliffs".into(), JsonValue::Array(cliffs));
    JsonValue::Object(m)
}

#[inline(never)]
pub fn dedup_stats_to_json(d: &EdgeDedupStats) -> JsonValue {
    let mut m = BTreeMap::new();
    j_f64(&mut m, "dedup_ratio", d.dedup_ratio);
    j_ints(
        &mut m,
        &[
            ("logical_bytes_total", d.logical_bytes_total as i64),
            ("stored_bytes_total", d.stored_bytes_total as i64),
            ("unique_chunks", d.unique_chunks as i64),
            ("total_chunk_refs", d.total_chunk_refs as i64),
            ("chunk_logical_bytes", d.chunk_logical_bytes as i64),
            ("chunk_stored_bytes", d.chunk_stored_bytes as i64),
            ("unique_strings", d.unique_strings as i64),
            ("total_string_refs", d.total_string_refs as i64),
            ("string_logical_bytes", d.string_logical_bytes as i64),
            ("string_stored_bytes", d.string_stored_bytes as i64),
            ("unique_vectors", d.unique_vectors as i64),
            ("total_vector_refs", d.total_vector_refs as i64),
            ("vector_logical_bytes", d.vector_logical_bytes as i64),
            ("vector_stored_bytes", d.vector_stored_bytes as i64),
            ("frames_stored", d.frames_stored as i64),
            ("frame_logical_bytes", d.frame_logical_bytes as i64),
            ("frame_stored_bytes", d.frame_stored_bytes as i64),
            ("sensor_frames_stored", d.sensor_frames_stored as i64),
            ("sensor_logical_bytes", d.sensor_logical_bytes as i64),
            ("sensor_stored_bytes", d.sensor_stored_bytes as i64),
        ],
    );
    JsonValue::Object(m)
}

#[inline(never)]
pub fn edge_stats_to_json(s: &EdgeStats) -> JsonValue {
    let mut m = BTreeMap::new();
    j_ints(
        &mut m,
        &[
            ("spans", s.spans as i64),
            ("merkle_nodes", s.merkle_nodes as i64),
            ("blobs", s.blobs as i64),
            ("vectors", s.vectors as i64),
            ("memories", s.memories as i64),
            ("memory_edges", s.memory_edges as i64),
            ("frames", s.frames as i64),
            ("sensor_frames", s.sensor_frames as i64),
        ],
    );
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

    #[test]
    fn test_c_abi_compaction_and_flight_recorder_exports() {
        let seed = [0x5Au8; 32];
        assert_eq!(unsafe { traject_edge_seed_entropy(seed.as_ptr(), seed.len()) }, 0);

        let h = traject_edge_open();
        assert!(!h.is_null());

        // Helper to invoke out_ptr/out_len C-ABI calls safely
        let read_out_json = |ptr: *mut u8, len: usize| -> JsonValue {
            assert!(!ptr.is_null() && len > 0);
            let s = unsafe {
                std::str::from_utf8(std::slice::from_raw_parts(ptr, len))
                    .unwrap()
                    .to_string()
            };
            unsafe { traject_edge_free_bytes(ptr, len) };
            json::parse(&s).unwrap()
        };

        // 1. Record compaction turns + compaction edge
        let mut out_ptr: *mut u8 = ptr::null_mut();
        let mut out_len: usize = 0;
        let t0_req = r#"{"trace_id":"cabi-tr","role":"system","content":"NEVER modify Cargo.toml."}"#;
        assert_eq!(
            unsafe {
                tdb_edge_compaction_record_json(
                    h,
                    t0_req.as_ptr() as *const c_char,
                    t0_req.len(),
                    &mut out_ptr,
                    &mut out_len,
                )
            },
            0
        );
        let t0 = read_out_json(out_ptr, out_len);
        let t0_h = t0.get("turn_hash").unwrap().as_str().unwrap().to_string();

        let t1_req = format!(
            r#"{{"trace_id":"cabi-tr","parent_hash":"{t0_h}","role":"user","content":"Fix E0597 in src/storage/wal.rs timeout 500ms","tool_name":"fs_read"}}"#
        );
        assert_eq!(
            unsafe {
                tdb_edge_compaction_record_json(
                    h,
                    t1_req.as_ptr() as *const c_char,
                    t1_req.len(),
                    &mut out_ptr,
                    &mut out_len,
                )
            },
            0
        );
        let t1 = read_out_json(out_ptr, out_len);
        let t1_h = t1.get("turn_hash").unwrap().as_str().unwrap().to_string();

        let s1_req = format!(
            r#"{{"trace_id":"cabi-tr","parent_hash":"{t0_h}","role":"system","content":"[Summary] Fixed src/storage/wal.rs (500ms)."}}"#
        );
        assert_eq!(
            unsafe {
                tdb_edge_compaction_record_json(
                    h,
                    s1_req.as_ptr() as *const c_char,
                    s1_req.len(),
                    &mut out_ptr,
                    &mut out_len,
                )
            },
            0
        );
        let s1 = read_out_json(out_ptr, out_len);
        let s1_h = s1.get("turn_hash").unwrap().as_str().unwrap().to_string();

        let edge_req = format!(
            r#"{{"kind":"edge","trace_id":"cabi-tr","compaction_seq":1,"pre_compaction_head":"{t1_h}","compacted_turn_hashes":["{t1_h}"],"summary_node_hash":"{s1_h}","strategy":"sliding_summary"}}"#
        );
        assert_eq!(
            unsafe {
                tdb_edge_compaction_record_json(
                    h,
                    edge_req.as_ptr() as *const c_char,
                    edge_req.len(),
                    &mut out_ptr,
                    &mut out_len,
                )
            },
            0
        );
        let edge_res = read_out_json(out_ptr, out_len);
        assert_eq!(edge_res.get("compaction_seq").and_then(JsonValue::as_i64), Some(1));

        // Rehydrate full_lossless -> recovers t0 and t1
        let tid = "cabi-tr";
        let mode = "full_lossless";
        assert_eq!(
            unsafe {
                tdb_edge_compaction_rehydrate_json(
                    h,
                    tid.as_ptr() as *const c_char,
                    tid.len(),
                    mode.as_ptr() as *const c_char,
                    mode.len(),
                    &mut out_ptr,
                    &mut out_len,
                )
            },
            0
        );
        let reh = read_out_json(out_ptr, out_len);
        assert_eq!(reh.get("turns").unwrap().as_array().unwrap().len(), 2);

        // Analyze dropped-entity recall -> detects dropped E0597 and fs_read
        assert_eq!(
            unsafe {
                tdb_edge_compaction_analyze_json(
                    h,
                    tid.as_ptr() as *const c_char,
                    tid.len(),
                    &mut out_ptr,
                    &mut out_len,
                )
            },
            0
        );
        let ana = read_out_json(out_ptr, out_len);
        assert_eq!(ana.get("compaction_count").and_then(JsonValue::as_i64), Some(1));
        assert!(ana.get("entity_drop_rate").and_then(JsonValue::as_f64).unwrap() > 0.0);

        // 2. Enable encryption -> propagates to Flight Recorder -> deploy policy -> ingest -> drain -> ack
        let key_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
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
        let policy = r#"{"policy_id":"cabi-fsd","version":1,"fleet_id":"fleet-cabi","vehicle_or_node_id":"vin-1","max_ring_bytes":65536,"max_ring_duration_ms":10000,"rules":[{"rule_id":"p0_steer","priority":0,"pre_trigger_ms":1000,"post_trigger_ms":500,"cooldown_ms":100,"max_clips_per_hour":60,"condition":{"type":"human_steering_override","min_torque_nm":4.0}}]}"#;
        assert_eq!(
            unsafe {
                tdb_edge_flight_deploy_policy_json(
                    h,
                    policy.as_ptr() as *const c_char,
                    policy.len(),
                )
            },
            0
        );

        let f1 = r#"{"timestamp_ms":1000,"modality":"camera:0","payload_text":"CABI_FSD_CANARY_9911","metrics":{"ego_speed_mps":20.0}}"#;
        let f2 = r#"{"timestamp_ms":1500,"modality":"can_bus","payload_text":"steer_override","metrics":{"steering_override":6.5}}"#;
        let f3 = r#"{"timestamp_ms":2500,"modality":"camera:0","payload_text":"post_trigger_frame"}"#;
        for (idx, frame) in [f1, f2, f3].iter().enumerate() {
            assert_eq!(
                unsafe {
                    tdb_edge_flight_ingest_frame_json(
                        h,
                        frame.as_ptr() as *const c_char,
                        frame.len(),
                        &mut out_ptr,
                        &mut out_len,
                    )
                },
                0
            );
            let ev = read_out_json(out_ptr, out_len);
            if idx == 1 {
                assert_eq!(ev.get("triggered").and_then(JsonValue::as_bool), Some(true));
            }
        }

        assert_eq!(
            unsafe { tdb_edge_flight_drain_clips_json(h, 1024 * 1024, &mut out_ptr, &mut out_len) },
            0
        );
        let batch = read_out_json(out_ptr, out_len);
        assert_eq!(batch.get("clip_count").and_then(JsonValue::as_i64), Some(1));
        let clip0 = &batch.get("clips").unwrap().as_array().unwrap()[0];
        assert_eq!(clip0.get("encrypted").and_then(JsonValue::as_bool), Some(true));
        let tdfr = base64_decode(clip0.get("tdfr_b64").unwrap().as_str().unwrap()).unwrap();
        assert_eq!(&tdfr[0..4], b"TDFR");
        assert!(
            !tdfr
                .windows(b"CABI_FSD_CANARY_9911".len())
                .any(|w| w == b"CABI_FSD_CANARY_9911")
        );

        let clip_id = clip0.get("clip_id").unwrap().as_str().unwrap();
        assert_eq!(
            unsafe {
                tdb_edge_flight_ack_clip(h, clip_id.as_ptr() as *const c_char, clip_id.len())
            },
            1
        );
        // Second ack is idempotent -> returns 0
        assert_eq!(
            unsafe {
                tdb_edge_flight_ack_clip(h, clip_id.as_ptr() as *const c_char, clip_id.len())
            },
            0
        );

        // Null handle safety checks
        assert_eq!(
            unsafe { tdb_edge_flight_drain_clips_json(ptr::null_mut(), 1024, &mut out_ptr, &mut out_len) },
            -1
        );
        assert_eq!(
            unsafe { tdb_edge_flight_ack_clip(h, b"bad".as_ptr() as *const c_char, 3) },
            -1
        );

        unsafe { traject_edge_close(h) };
    }
}
