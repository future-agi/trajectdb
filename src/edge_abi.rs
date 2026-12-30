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
use std::collections::BTreeMap;
use std::ffi::CString;
use std::os::raw::c_char;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;
use std::sync::Mutex;

use crate::codec::base64::{base64_decode, base64_decode_bounded, base64_encode};
use crate::codec::json::{self, JsonValue};
use crate::crypto::xchacha20;
use crate::edge::{
    frozen_clips_batch_to_json, inv_arg, j_bool, j_f64, j_f64s, j_int, j_ints, j_set, j_str,
    j_str_arr, j_str_opt, j_str_req, j_strs, j_strict_opt_i64, j_strict_opt_usize, j_u64,
    lock_poisoned, parse_hash32, parse_messages_arr, parse_span_from_json,
    parse_span_meta_from_json, too_large, EdgeDedupStats, EdgeDistanceMetric, EdgeKvCacheStats,
    EdgeSearchHit, EdgeSpan, EdgeStats, EdgeSyncDelta, EdgeSyncManifest, Hash32Set, TrajectEdgeDb,
    DEFAULT_WAL_CHECKPOINT_THRESHOLD_BYTES, MAX_EDGE_SNAPSHOT_BYTES, MAX_PROLLY_REQUEST_HASHES,
};
use crate::edge_compaction::EDGE_MAX_LEDGER_BYTES;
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

#[inline(never)]
fn set_last_error_str(msg: &str) {
    let clean = msg.replace('\0', " ");
    let _ = EDGE_LAST_ERROR.try_with(|slot| {
        if let Ok(mut guard) = slot.try_borrow_mut() {
            *guard = CString::new(clean).ok();
        }
    });
}

#[inline(never)]
fn set_last_error_db(err: &DbError) {
    set_last_error_str(&err.format_edge_error());
}

#[inline]
fn set_last_error(msg: impl AsRef<str>) {
    set_last_error_str(msg.as_ref());
}

#[inline(never)]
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

#[cfg(test)]
thread_local! {
    // Makes the next `alloc_raw` call on this thread report a failed allocation.
    static FAIL_NEXT_ALLOC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn alloc_raw(len: usize) -> *mut u8 {
    #[cfg(test)]
    if FAIL_NEXT_ALLOC.replace(false) {
        return ptr::null_mut();
    }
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
        return set_err_rc(e);
    }
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<()> {
        // SAFETY: caller guarantees `ptr` is valid for `len` bytes and bounds were validated.
        let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
        xchacha20::seed_edge_entropy(slice)
    }));
    match res {
        Ok(Ok(())) => 0,
        Ok(Err(e)) => set_err_rc(e),
        Err(_) => {
            set_last_error("panic in FFI");
            -1
        }
    }
}

/// RAII `Drop`-based volatile-zeroization guard for stack-allocated 256-bit key material.
/// Guarantees zeroization on every exit path, including early `?` error returns and unwinds.
struct ZeroizeKey32([u8; 32]);

impl ZeroizeKey32 {
    #[inline]
    fn new(key: [u8; 32]) -> Self {
        Self(key)
    }

    #[inline]
    fn copy_out(&self) -> [u8; 32] {
        self.0
    }
}

impl Drop for ZeroizeKey32 {
    fn drop(&mut self) {
        xchacha20::zeroize_bytes(&mut self.0);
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
    // SAFETY: Caller guarantees `handle` is live or NULL and `key_hex_ptr` is readable for 64 bytes;
    // `run_tdb_rc_dyn` checks null handles and catches panics across the FFI boundary.
    unsafe {
        run_tdb_rc_dyn(handle, &mut |db| {
            validate_ffi_byte_slice(key_hex_ptr as *const u8, key_hex_len, 64)?;
            let hex_slice = std::slice::from_raw_parts(key_hex_ptr as *const u8, key_hex_len);
            let key = ZeroizeKey32::new(xchacha20::parse_key_hex_32(hex_slice)?);
            db.set_encryption_key(key.copy_out())?;
            Ok(0)
        })
    }
}

/// Derive a 256-bit XChaCha20-Poly1305 key via RFC 2898 PBKDF2-HMAC-SHA256 (`600,000` iterations)
/// and enable encryption on `handle`. Returns `0` on success, `-1` on error.
///
/// # Safety
/// `handle` must be valid, `pass_ptr` readable for `pass_len` bytes, `salt_ptr` readable for `salt_len` bytes (`>= 16`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn traject_edge_set_encryption_passphrase(
    handle: *mut TrajectEdgeHandle,
    pass_ptr: *const c_char,
    pass_len: usize,
    salt_ptr: *const u8,
    salt_len: usize,
) -> i32 {
    if pass_ptr.is_null()
        || pass_len == 0
        || salt_ptr.is_null()
        || salt_len < crate::crypto::xchacha20::MIN_KDF_SALT_LEN
    {
        set_last_error("invalid passphrase or salt (salt must be at least 16 bytes)");
        return -1;
    }
    // SAFETY: Caller guarantees `handle` is live or NULL and `pass_ptr`/`salt_ptr` are readable
    // for `pass_len`/`salt_len` bytes; bounds are re-validated inside `run_tdb_rc_dyn`.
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
    // SAFETY: Caller guarantees `handle` is live or NULL; `run_tdb_rc_dyn` checks null and catches panics.
    unsafe { run_tdb_rc_dyn(handle, &mut |db| Ok(i32::from(db.is_encrypted()))) }
}

/// Enable XChaCha20-Poly1305 encryption on `handle` using a raw 32-byte 256-bit key.
/// Stack copies are volatile-zeroized before returning. Returns `0` on success, `-1` on error.
/// Native non-WASM convenience export (0 bytes added to `trajectdb.wasm`).
///
/// # Safety
/// `handle` must be a valid handle returned by `traject_edge_open*`, and `key_ptr` must be
/// readable for `key_len` bytes (`key_len == 32`).
#[cfg(not(target_arch = "wasm32"))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn traject_edge_set_encryption_key_bytes(
    handle: *mut TrajectEdgeHandle,
    key_ptr: *const u8,
    key_len: usize,
) -> i32 {
    if key_ptr.is_null() || key_len != 32 {
        set_last_error("encryption key must be exactly 32 raw bytes");
        return -1;
    }
    // SAFETY: Caller guarantees `handle` is live or NULL and `key_ptr` is readable for 32 bytes;
    // `run_tdb_rc_dyn` checks null handles and catches panics across the FFI boundary.
    unsafe {
        run_tdb_rc_dyn(handle, &mut |db| {
            validate_ffi_byte_slice(key_ptr, key_len, 32)?;
            let slice = std::slice::from_raw_parts(key_ptr, 32);
            let mut raw = [0u8; 32];
            raw.copy_from_slice(slice);
            let key = ZeroizeKey32::new(raw);
            xchacha20::zeroize_bytes(&mut raw);
            db.set_encryption_key(key.copy_out())?;
            Ok(0)
        })
    }
}

/// Open a `TrajectEdgeDb` from a serialized `.tedge` snapshot (`TEDE` v1 encrypted or `TEDG` plaintext)
/// using an optional raw 32-byte 256-bit encryption key (`key_ptr == NULL && key_len == 0` for plaintext).
/// Fails closed on encrypted snapshots without a key, wrong keys, invalid key length, or tampered bytes.
/// Native non-WASM convenience export (0 bytes added to `trajectdb.wasm`).
///
/// # Safety
/// `bytes_ptr` must be valid for `bytes_len` bytes; if `key_len > 0`, `key_ptr` must be valid for
/// `key_len` bytes (`key_len == 32`).
#[cfg(not(target_arch = "wasm32"))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn traject_edge_from_snapshot_with_key_bytes(
    bytes_ptr: *const u8,
    bytes_len: usize,
    key_ptr: *const u8,
    key_len: usize,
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
    let has_key = !(key_ptr.is_null() && key_len == 0);
    if has_key {
        if key_ptr.is_null() || key_len != 32 {
            set_last_error("encryption key must be exactly 32 raw bytes");
            return ptr::null_mut();
        }
        if let Err(e) = validate_ffi_byte_slice(key_ptr, key_len, 32) {
            set_last_error(e.to_string());
            return ptr::null_mut();
        }
    }
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<*mut TrajectEdgeHandle> {
        // SAFETY: validated non-null `bytes_ptr` for `bytes_len` bytes.
        let slice = unsafe { std::slice::from_raw_parts(bytes_ptr, bytes_len) };
        let key_opt = if has_key {
            // SAFETY: validated non-null 32-byte key slice.
            let key_slice = unsafe { std::slice::from_raw_parts(key_ptr, 32) };
            let mut raw = [0u8; 32];
            raw.copy_from_slice(key_slice);
            let guard = ZeroizeKey32::new(raw);
            xchacha20::zeroize_bytes(&mut raw);
            Some(guard)
        } else {
            None
        };
        let db = TrajectEdgeDb::from_snapshot_bytes_with_key(
            slice,
            key_opt.as_ref().map(ZeroizeKey32::copy_out),
        )?;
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

/// Choose the `.tedge` format level of snapshots `handle` writes: `1` (the default, the layout
/// earlier releases read) or `2` (snapshots sealed by a passphrase key also carry a KDF block
/// with the KDF id, round count and salt; releases before level 2 refuse these files). Lowering
/// the level to `1` is refused while the active key came from a level-2 passphrase.
/// Returns `0` on success, `-1` on error. Native non-WASM export (0 bytes added to `trajectdb.wasm`).
///
/// # Safety
/// `handle` must be a valid handle returned by `traject_edge_open*` (or NULL).
#[cfg(not(target_arch = "wasm32"))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn traject_edge_set_format_level(
    handle: *mut TrajectEdgeHandle,
    level: u32,
) -> i32 {
    // SAFETY: Caller guarantees `handle` is live or NULL; `run_tdb_rc_dyn` checks null and catches panics.
    unsafe {
        run_tdb_rc_dyn(handle, &mut |db| {
            let level =
                u8::try_from(level).map_err(|_| inv_arg("edge format level must be 1 or 2"))?;
            db.set_edge_format_level(level)?;
            Ok(0)
        })
    }
}

/// Return the `.tedge` format level `handle` writes (`1` or `2`), or `-1` on error.
/// Native non-WASM export (0 bytes added to `trajectdb.wasm`).
///
/// # Safety
/// `handle` must be a valid handle returned by `traject_edge_open*` (or NULL).
#[cfg(not(target_arch = "wasm32"))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn traject_edge_format_level(handle: *mut TrajectEdgeHandle) -> i32 {
    // SAFETY: Caller guarantees `handle` is live or NULL; `run_tdb_rc_dyn` checks null and catches panics.
    unsafe { run_tdb_rc_dyn(handle, &mut |db| Ok(i32::from(db.edge_format_level()))) }
}

/// At format level 2, derive a 256-bit XChaCha20-Poly1305 key with PBKDF2-HMAC-SHA256
/// (`600,000` iterations) from the passphrase and a 16-byte salt taken from the platform CSPRNG,
/// and activate it. The salt is written to the KDF block of every snapshot this key seals, so the
/// passphrase alone opens them. Refused at format level 1. Returns `0` on success, `-1` on error.
/// Native non-WASM export (0 bytes added to `trajectdb.wasm`).
///
/// # Safety
/// `handle` must be valid and `pass_ptr` readable for `pass_len` bytes.
#[cfg(not(target_arch = "wasm32"))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn traject_edge_set_encryption_passphrase_generated_salt(
    handle: *mut TrajectEdgeHandle,
    pass_ptr: *const c_char,
    pass_len: usize,
) -> i32 {
    if pass_ptr.is_null() || pass_len == 0 {
        set_last_error("passphrase pointer is null or empty");
        return -1;
    }
    // SAFETY: Caller guarantees `handle` is live or NULL and `pass_ptr` is readable for `pass_len` bytes.
    unsafe {
        run_tdb_rc_dyn(handle, &mut |db| {
            let pass_str = ffi_utf8(pass_ptr, pass_len, 64 * 1024)?;
            db.set_encryption_passphrase_with_generated_salt(pass_str)?;
            Ok(0)
        })
    }
}

/// Open an encrypted `.tedge` snapshot written at format level 2 using only the passphrase: the
/// salt and round count come from the snapshot's KDF block, whose KDF id, round count and salt
/// length are checked against fixed bounds before any key derivation. A snapshot without a KDF
/// block is refused; derive its key from the application's salt and use
/// `traject_edge_from_snapshot_with_key_bytes`. Returns NULL on failure (inspect
/// `traject_edge_last_error()`). Native non-WASM export (0 bytes added to `trajectdb.wasm`).
///
/// # Safety
/// `bytes_ptr` must be valid for `bytes_len` bytes and `pass_ptr` for `pass_len` bytes.
#[cfg(not(target_arch = "wasm32"))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn traject_edge_from_snapshot_with_passphrase(
    bytes_ptr: *const u8,
    bytes_len: usize,
    pass_ptr: *const c_char,
    pass_len: usize,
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
    if pass_ptr.is_null() || pass_len == 0 {
        set_last_error("passphrase pointer is null or empty");
        return ptr::null_mut();
    }
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<*mut TrajectEdgeHandle> {
        // SAFETY: `pass_ptr` is non-null and the caller guarantees `pass_len` readable bytes;
        // `ffi_utf8` checks the bounds and UTF-8.
        let pass_str = unsafe { ffi_utf8(pass_ptr, pass_len, 64 * 1024)? };
        // SAFETY: validated non-null `bytes_ptr` for `bytes_len` bytes.
        let slice = unsafe { std::slice::from_raw_parts(bytes_ptr, bytes_len) };
        let db = TrajectEdgeDb::from_snapshot_bytes_with_passphrase(slice, pass_str)?;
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

/// Open (or create) a crash-safe persistent `.tedge` + `.tedge.wal` database at `path`.
/// Pass `key_hex_ptr == NULL && key_hex_len == 0` for plaintext, or a 64-char hex 256-bit key
/// for XChaCha20-Poly1305 encrypted (`TEDE` v1 + `TEWE` v1) persistence.
/// Pass `checkpoint_threshold_bytes == 0` to use the engine default threshold.
/// Native non-WASM export (0 bytes added to `trajectdb.wasm`).
///
/// # Safety
/// `path_ptr` must be valid UTF-8 for `path_len` bytes; if `key_hex_len > 0`, `key_hex_ptr`
/// must be valid for `key_hex_len` bytes.
#[cfg(not(target_arch = "wasm32"))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn traject_edge_open_persistent(
    path_ptr: *const c_char,
    path_len: usize,
    key_hex_ptr: *const c_char,
    key_hex_len: usize,
    wal_sync: i32,
    checkpoint_threshold_bytes: usize,
) -> *mut TrajectEdgeHandle {
    clear_last_error();
    if path_ptr.is_null() || path_len == 0 {
        set_last_error("persistent path pointer is null or empty");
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
        // SAFETY: `path_ptr` was checked non-null and caller guarantees `path_len` readable bytes.
        let path = unsafe { ffi_utf8(path_ptr, path_len, 65_536)? };
        if path.trim().is_empty() {
            return Err(inv_arg("persistent path must not be blank"));
        }
        let thresh = if checkpoint_threshold_bytes == 0 {
            DEFAULT_WAL_CHECKPOINT_THRESHOLD_BYTES
        } else {
            checkpoint_threshold_bytes
        };
        let sync = wal_sync != 0;
        let db = if has_key {
            // SAFETY: validated non-null 64-byte hex slice.
            let hex_slice =
                unsafe { std::slice::from_raw_parts(key_hex_ptr as *const u8, key_hex_len) };
            let key = ZeroizeKey32::new(xchacha20::parse_key_hex_32(hex_slice)?);
            let wal_path = TrajectEdgeDb::wal_path_for(path);
            TrajectEdgeDb::open_with_wal_encrypted_options(
                path,
                wal_path,
                key.copy_out(),
                sync,
                thresh,
            )?
        } else {
            TrajectEdgeDb::open_persistent_with_options(path, sync, thresh)?
        };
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

/// Flush & `sync_data()` the active native `.tedge.wal` file descriptor on `handle`.
/// Returns `0` on success, `-1` on error. Native non-WASM export (0 bytes added to `trajectdb.wasm`).
///
/// # Safety
/// `handle` must be a valid handle returned by `traject_edge_open*` (or NULL).
#[cfg(not(target_arch = "wasm32"))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn traject_edge_flush_wal(handle: *mut TrajectEdgeHandle) -> i32 {
    // SAFETY: Caller guarantees `handle` is live or NULL; `run_tdb_rc_dyn` checks null and catches panics.
    unsafe {
        run_tdb_rc_dyn(handle, &mut |db| {
            db.sync_wal()?;
            Ok(0)
        })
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
        set_last_error_db(&e);
        return ptr::null_mut();
    }
    let has_key = !(key_hex_ptr.is_null() && key_hex_len == 0);
    if has_key {
        if key_hex_ptr.is_null() || key_hex_len != 64 {
            set_last_error("encryption key hex must be exactly 64 hex characters");
            return ptr::null_mut();
        }
        if let Err(e) = validate_ffi_byte_slice(key_hex_ptr as *const u8, key_hex_len, 64) {
            set_last_error_db(&e);
            return ptr::null_mut();
        }
    }
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<*mut TrajectEdgeHandle> {
        // SAFETY: validated non-null `bytes_ptr` for `bytes_len` bytes.
        let slice = unsafe { std::slice::from_raw_parts(bytes_ptr, bytes_len) };
        let key_opt = if has_key {
            // SAFETY: validated non-null 64-byte hex slice.
            let hex_slice =
                unsafe { std::slice::from_raw_parts(key_hex_ptr as *const u8, key_hex_len) };
            Some(ZeroizeKey32::new(xchacha20::parse_key_hex_32(hex_slice)?))
        } else {
            None
        };
        let db = TrajectEdgeDb::from_snapshot_bytes_with_key(
            slice,
            key_opt.as_ref().map(ZeroizeKey32::copy_out),
        )?;
        Ok(Box::into_raw(Box::new(TrajectEdgeHandle {
            inner: Mutex::new(db),
        })))
    }));
    match res {
        Ok(Ok(handle)) => handle,
        Ok(Err(e)) => {
            set_last_error_db(&e);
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
            return Err(DbError::ResourceExhausted(
                "out of memory allocating snapshot buffer".into(),
            ));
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
            set_last_error_db(&e);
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
        set_last_error_db(&e);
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
        if let Some(warning) = db.checkpoint_warning() {
            set_last_error(warning);
        }
        Ok(string_to_c_ptr(out.to_canonical_string()))
    }));
    match res {
        Ok(Ok(ptr_out)) => ptr_out,
        Ok(Err(e)) => {
            set_last_error_db(&e);
            ptr::null_mut()
        }
        Err(_) => {
            set_last_error_str("panic in FFI");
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
            |db, req| {
                let req = req.ok_or_else(|| inv_arg("missing JSON input"))?;
                dispatch_json_op(db, req)
            },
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
            |db, _| Ok(db.prolly_sync_summary().to_json()),
        )
    }
}

/// Return bounded Prolly-Tree children (internal nodes) or leaf entries for the requested
/// JSON array (or `{"hashes":[...]}` / `{"parent_hashes":[...]}`) of 64-char hex node hashes.
/// More than 256 distinct hashes are an error. A hash missing from `nodes` is not in this store.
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
            |db, val| {
                let val = val.ok_or_else(|| inv_arg("missing hashes JSON input"))?;
                prolly_children_json_from_val(db, val)
            },
        )
    }
}

/// Build an `EdgeSyncDelta` page for the given Prolly keys
/// (`chunk:<hex>`, `node:<hex>`, `span:<id>`, `mem:<id>`). Accepts either a JSON array of key
/// strings or `{"keys":[...]}` / `{"needed_keys":[...]}`. Merkle ancestors are sent only when the
/// list names them; a partial list needs `"include_ancestors":true`. Free with
/// `traject_edge_free_str`.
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
            |db, val| {
                let val = val.ok_or_else(|| inv_arg("missing keys JSON input"))?;
                build_delta_for_keys_json_from_val(db, val)
            },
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
    // SAFETY: Caller guarantees non-null `ptr` is readable for `len` bytes; `ffi_utf8` checks bounds and UTF-8.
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
        return Err(DbError::ResourceExhausted(
            "out of memory allocating JSON response buffer".into(),
        ));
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
        let rc = f(&mut db)?;
        if let Some(warning) = db.checkpoint_warning() {
            set_last_error(warning);
        }
        Ok(rc)
    }));
    match res {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => {
            set_last_error_db(&e);
            -1
        }
        Err(_) => {
            set_last_error_str("panic in FFI");
            -1
        }
    }
}

#[inline(never)]
fn set_err_rc(e: DbError) -> i32 {
    set_last_error_db(&e);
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
    let prep = catch_unwind(AssertUnwindSafe(|| -> Result<String> {
        validate_out_slots(out_ptr, out_len, &[(in_ptr as *const u8, in_len)])?;
        // Read & copy input BEFORE zeroing output slots so inputs can never be clobbered.
        // SAFETY: Caller guarantees `in_ptr` is readable for `in_len` bytes when non-null.
        let input_res = unsafe { ffi_utf8_nonempty_owned(in_ptr, in_len, max_in_len) };
        // SAFETY: `validate_out_slots` verified non-null, non-overlapping output pointers.
        unsafe { init_out_buf(out_ptr, out_len)? };
        input_res
    }));
    let input = match prep {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return set_err_rc(e),
        Err(_) => {
            set_last_error_str("panic in FFI");
            return -1;
        }
    };
    // SAFETY: Caller guarantees `handle` is live or NULL and `out_ptr`/`out_len` are writable
    // non-overlapping output slots (already validated above).
    unsafe {
        run_tdb_rc_dyn(handle, &mut |db| {
            let out_json = f(db, &input)?;
            write_out_json_buf(out_json, out_ptr, out_len)?;
            Ok(0)
        })
    }
}

/// Apply a verified `EdgeSyncDelta` JSON payload directly without routing through `dispatch_json_op`.
/// Eliminates any possibility of untrusted delta JSON hijacking other JSON command `"op"`s.
/// Writes a newly allocated UTF-8 JSON report buffer to `*out_ptr` / `*out_len`.
/// Caller MUST free `*out_ptr` via `traject_edge_free_bytes(*out_ptr, *out_len)`.
/// Returns `0` on success, `-1` on error.
///
/// # Safety
/// `handle` must be valid, `delta_ptr` readable for `delta_len` bytes, and `out_ptr`/`out_len`
/// writable and non-overlapping with each other and `delta_ptr`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn traject_edge_apply_sync_delta_json(
    handle: *mut TrajectEdgeHandle,
    delta_ptr: *const c_char,
    delta_len: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: Caller upholds handle, input buffer, and output slot contracts for `run_tdb_str_in_out`.
    unsafe {
        run_tdb_str_in_out(
            handle,
            delta_ptr,
            delta_len,
            MAX_EDGE_SNAPSHOT_BYTES,
            out_ptr,
            out_len,
            |db, raw| {
                let val = json::parse(raw)?;
                let delta = EdgeSyncDelta::from_json(&val)?;
                Ok(db.apply_sync_delta(&delta)?.to_json().to_canonical_string())
            },
        )
    }
}

/// Ingest a single telemetry span JSON object directly without routing through `dispatch_json_op`.
/// Eliminates any possibility of untrusted span JSON hijacking other JSON command `"op"`s.
/// Writes a newly allocated UTF-8 JSON acknowledgement (`{"ok":true,"spans":N}`) to `*out_ptr`/`*out_len`.
/// Caller MUST free `*out_ptr` via `traject_edge_free_bytes(*out_ptr, *out_len)`.
/// Returns `0` on success, `-1` on error.
///
/// # Safety
/// `handle` must be valid, `span_ptr` readable for `span_len` bytes, and `out_ptr`/`out_len`
/// writable and non-overlapping with each other and `span_ptr`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn traject_edge_ingest_span_json(
    handle: *mut TrajectEdgeHandle,
    span_ptr: *const c_char,
    span_len: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: Caller upholds handle, input buffer, and output slot contracts for `run_tdb_str_in_out`.
    unsafe {
        run_tdb_str_in_out(
            handle,
            span_ptr,
            span_len,
            MAX_EDGE_SNAPSHOT_BYTES,
            out_ptr,
            out_len,
            |db, raw| {
                let val = json::parse(raw)?;
                Ok(ingest_span_val(db, &val)?.to_canonical_string())
            },
        )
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
    // SAFETY: Caller upholds handle, input buffer, and output slot contracts for `run_tdb_str_in_out`.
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
    let prep = catch_unwind(AssertUnwindSafe(|| -> Result<(String, String)> {
        validate_out_slots(
            out_ptr,
            out_len,
            &[
                (trace_ptr as *const u8, trace_len),
                (mode_ptr as *const u8, mode_len),
            ],
        )?;
        let inputs_res: Result<(String, String)> = (|| {
            // SAFETY: Caller guarantees `trace_ptr` is readable for `trace_len` bytes when non-null.
            let trace_id = unsafe { ffi_utf8_nonempty_owned(trace_ptr, trace_len, 65_536)? };
            // SAFETY: Caller guarantees `mode_ptr` is readable for `mode_len` bytes when non-null.
            let mode = unsafe { ffi_utf8_nonempty_owned(mode_ptr, mode_len, 256)? };
            Ok((trace_id, mode))
        })();
        // SAFETY: `validate_out_slots` verified non-null, non-overlapping output pointers.
        unsafe { init_out_buf(out_ptr, out_len)? };
        inputs_res
    }));
    let (trace_id, mode) = match prep {
        Ok(Ok(pair)) => pair,
        Ok(Err(e)) => return set_err_rc(e),
        Err(_) => {
            set_last_error_str("panic in FFI");
            return -1;
        }
    };
    // SAFETY: Caller guarantees `handle` is live or NULL and `out_ptr`/`out_len` are writable
    // non-overlapping output slots (already validated above).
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
    // SAFETY: Caller upholds handle, input buffer, and output slot contracts for `run_tdb_str_in_out`.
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
    // SAFETY: Caller guarantees `handle` is live or NULL and `policy_ptr` is readable for `policy_len` bytes.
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
    // SAFETY: Caller upholds handle, input buffer, and output slot contracts for `run_tdb_str_in_out`.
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
    match catch_unwind(AssertUnwindSafe(|| -> Result<()> {
        // SAFETY: Caller guarantees `out_ptr`/`out_len` are writable non-overlapping slots;
        // `init_out_buf` validates null/overlap before writing.
        unsafe { init_out_buf(out_ptr, out_len) }
    })) {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return set_err_rc(e),
        Err(_) => {
            set_last_error_str("panic in FFI");
            return -1;
        }
    }
    // SAFETY: Caller guarantees `handle` is live or NULL and `out_ptr`/`out_len` are writable
    // non-overlapping output slots (validated by `init_out_buf` above).
    unsafe {
        run_tdb_rc_dyn(handle, &mut |db| {
            let clips = db.flight_upload_mut().drain_upload_batch(max_bytes);
            let out_json = frozen_clips_batch_to_json(&clips).to_canonical_string();
            if let Err(e) = write_out_json_buf(out_json, out_ptr, out_len) {
                for clip in clips {
                    let _ = db.flight_upload_mut().nack_upload(clip);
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
    // SAFETY: Caller guarantees `handle` is live or NULL and `clip_id_ptr` is readable for 64 bytes.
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
    // SAFETY: Caller guarantees `handle` and `clip_id_ptr`/`clip_id_len` satisfy `run_tdb_clip_id_op`.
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
    // SAFETY: Caller guarantees `handle` and `clip_id_ptr`/`clip_id_len` satisfy `run_tdb_clip_id_op`.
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
    let mut seen = Hash32Set::new();
    let mut hashes = Vec::new();
    for item in arr {
        let s = item
            .as_str()
            .ok_or_else(|| inv_arg("prolly hash entry must be a string"))?;
        let hash = parse_hash32(s)?;
        if seen.insert(hash) {
            hashes.push(hash);
        }
    }
    // The lookup stops at this number, and the reply could not show that hashes were skipped.
    if hashes.len() > MAX_PROLLY_REQUEST_HASHES {
        return Err(too_large(
            "prolly request accepts at most 256 distinct node hashes; split the list",
        ));
    }
    let details = db.prolly_children_for_hashes(&hashes);
    let mut m = BTreeMap::new();
    j_set(
        &mut m,
        "nodes",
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
    let cursor = match val.as_object() {
        Some(obj) => opt_usize_checked(obj, "cursor", 0)?,
        None => 0,
    };
    let include_ancestors =
        val.get("include_ancestors").and_then(JsonValue::as_bool).unwrap_or(false);
    let page = db.keyed_sync_page(&keys, cursor, include_ancestors);
    page.check_page()?;
    Ok(page.to_json())
}

// ── JSON Op Dispatcher ───────────────────────────────────────────────────────────────────────────

#[inline(never)]
fn opt_usize_checked(
    obj: &BTreeMap<String, JsonValue>,
    key: &str,
    default: usize,
) -> Result<usize> {
    match obj.get(key) {
        None | Some(JsonValue::Null) => Ok(default),
        Some(v) => {
            let u = v
                .as_u64()
                .ok_or_else(|| inv_arg("integer parameter must be a non-negative integer"))?;
            usize::try_from(u).map_err(|_| inv_arg("integer parameter overflows usize"))
        }
    }
}

#[inline(never)]
fn opt_u32_checked(obj: &BTreeMap<String, JsonValue>, key: &str, default: u32) -> Result<u32> {
    match obj.get(key) {
        None | Some(JsonValue::Null) => Ok(default),
        Some(v) => {
            let u = v
                .as_u64()
                .ok_or_else(|| inv_arg("integer parameter must be a non-negative integer"))?;
            u32::try_from(u).map_err(|_| inv_arg("integer parameter overflows u32"))
        }
    }
}

#[inline(never)]
fn ok_json() -> JsonValue {
    let mut m = BTreeMap::new();
    j_bool(&mut m, "ok", true);
    JsonValue::Object(m)
}

/// Ingest a parsed span and build the `{"ok":true,"spans":N}` acknowledgement.
#[inline(never)]
fn ingest_span_ack(db: &mut TrajectEdgeDb, span: EdgeSpan) -> Result<JsonValue> {
    db.ingest_span(span)?;
    let mut m = BTreeMap::new();
    j_bool(&mut m, "ok", true);
    j_int(&mut m, "spans", db.span_count() as i64);
    Ok(JsonValue::Object(m))
}

#[inline(never)]
fn ingest_span_val(db: &mut TrajectEdgeDb, val: &JsonValue) -> Result<JsonValue> {
    ingest_span_ack(db, parse_span_from_json(val)?)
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
        "ingest_span" => ingest_span_val(db, obj.get("span").unwrap_or(req)),
        "ingest_messages" => {
            let trace_id = j_str_opt(req, "trace_id").unwrap_or("");
            let msgs_arr = obj
                .get("messages")
                .and_then(JsonValue::as_array)
                .ok_or_else(|| inv_arg("missing array 'messages'"))?;
            let role_contents = parse_messages_arr(msgs_arr);
            let meta = parse_span_meta_from_json(req);
            let res = db.ingest_messages(trace_id, &role_contents, meta)?;
            let mut m = BTreeMap::new();
            j_strs(
                &mut m,
                &[
                    ("span_id", &res.span_id),
                    ("trace_id", &res.trace_id),
                    ("head_hash", &res.head_hash),
                ],
            );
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
                j_strs(&mut o, &[("role", &role), ("content", &content)]);
                arr.push(JsonValue::Object(o));
            }
            let mut m = BTreeMap::new();
            j_set(&mut m, "messages", JsonValue::Array(arr));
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
                db.put_blob(&bytes)?
            } else {
                db.put_frame(
                    &bytes,
                    j_str_opt(req, "prev_frame_hash"),
                    opt_u32_checked(obj, "width", 0)?,
                    opt_u32_checked(obj, "height", 0)?,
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
            let top_k = opt_usize_checked(obj, "top_k", 10)?;
            let metric = match obj.get("metric") {
                None | Some(JsonValue::Null) => EdgeDistanceMetric::default(),
                // A value that is not a string fails like an unknown name.
                Some(v) => EdgeDistanceMetric::parse(v.as_str().unwrap_or_default())?,
            };
            let hits = if op == "search_vectors_rabitq4" {
                db.search_vectors_rabitq4_with_metric(&vector, namespace, top_k, metric)
            } else {
                db.search_vectors_with_metric(&vector, namespace, top_k, metric)
            };
            Ok(hits_to_json(hits))
        }
        "search_text" => {
            let top_k = opt_usize_checked(obj, "top_k", 10)?;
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
            let top_k = opt_usize_checked(obj, "top_k", 10)?;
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
            #[cfg(not(target_arch = "wasm32"))]
            db.remember(
                j_str_req(req, "id")?,
                j_str_req(req, "user_id")?,
                j_str_req(req, "content")?,
                embedding,
                j_u64(req, "valid_from_ms"),
                importance,
            )?;
            #[cfg(target_arch = "wasm32")]
            db.remember_at(
                j_str_req(req, "id")?,
                j_str_req(req, "user_id")?,
                j_str_req(req, "content")?,
                embedding,
                j_u64(req, "valid_from_ms"),
                importance,
                j_u64(req, "wall_ms"),
            )?;
            Ok(ok_json())
        }
        "recall_memory" => {
            let vector = match obj.get("vector") {
                Some(v) if !matches!(v, JsonValue::Null) => Some(parse_f32_vec(Some(v), "vector")?),
                _ => None,
            };
            let as_of_ms = obj.get("as_of_ms").and_then(JsonValue::as_u64);
            let top_k = opt_usize_checked(obj, "top_k", 5)?;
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
                j_strs(
                    &mut o,
                    &[("id", &h.id), ("user_id", &h.user_id), ("content", &h.content)],
                );
                j_f64s(&mut o, &[("score", h.score), ("importance", h.importance as f64)]);
                j_int(&mut o, "valid_from_ms", h.valid_from_ms as i64);
                j_set(
                    &mut o,
                    "valid_until_ms",
                    h.valid_until_ms
                        .map(|v| JsonValue::Int(v as i64))
                        .unwrap_or(JsonValue::Null),
                );
                let mut nbrs = Vec::with_capacity(h.neighbors.len());
                for n in h.neighbors {
                    let mut no = BTreeMap::new();
                    j_strs(
                        &mut no,
                        &[
                            ("relation", &n.relation),
                            ("direction", &n.direction),
                            ("target_id", &n.target_id),
                        ],
                    );
                    j_set(
                        &mut no,
                        "target_content",
                        n.target_content.map_or(JsonValue::Null, JsonValue::String),
                    );
                    nbrs.push(JsonValue::Object(no));
                }
                j_set(&mut o, "neighbors", JsonValue::Array(nbrs));
                arr.push(JsonValue::Object(o));
            }
            let mut m = BTreeMap::new();
            j_set(&mut m, "hits", JsonValue::Array(arr));
            Ok(JsonValue::Object(m))
        }
        "invalidate_memory" => {
            let invalidated = db.invalidate_memory(j_str_req(req, "id")?, j_u64(req, "invalid_at_ms"))?;
            let mut m = BTreeMap::new();
            j_bool(&mut m, "ok", true);
            j_bool(&mut m, "invalidated", invalidated);
            Ok(JsonValue::Object(m))
        }
        "add_memory_edge" => {
            db.add_memory_edge_checked(
                j_str_req(req, "from_id")?,
                j_str_req(req, "relation")?,
                j_str_req(req, "to_id")?,
            )?;
            Ok(ok_json())
        }
        "ingest_sensor_frame" => {
            let values = parse_f32_vec(obj.get("values"), "values")?;
            db.ingest_sensor_frame(
                j_str_opt(req, "episode_id").unwrap_or("default"),
                j_u64(req, "timestamp_ms"),
                j_str_opt(req, "modality").unwrap_or("imu"),
                values,
            )?;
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
                j_strs(&mut o, &[("episode_id", &f.episode_id), ("modality", &f.modality)]);
                j_int(&mut o, "timestamp_ms", f.timestamp_ms as i64);
                let mut vs = Vec::with_capacity(f.values.len());
                for v in f.values {
                    vs.push(JsonValue::Float(v as f64));
                }
                j_set(&mut o, "values", JsonValue::Array(vs));
                arr.push(JsonValue::Object(o));
            }
            let mut m = BTreeMap::new();
            j_set(&mut m, "frames", JsonValue::Array(arr));
            Ok(JsonValue::Object(m))
        }
        "match_trajectory" => {
            let traces = db.match_trajectory(j_str_req(req, "pattern")?)?;
            let mut m = BTreeMap::new();
            j_set(&mut m, "traces", j_str_arr(&traces));
            Ok(JsonValue::Object(m))
        }
        "detect_agent_loops" => {
            let min_repeats = opt_usize_checked(obj, "min_repeats", 3)?;
            let loops = db.detect_agent_loops(min_repeats);
            let mut arr = Vec::with_capacity(loops.len());
            for lp in loops {
                let mut o = BTreeMap::new();
                j_strs(
                    &mut o,
                    &[
                        ("trace_id", &lp.trace_id),
                        ("step_signature", &lp.step_signature),
                    ],
                );
                j_ints(
                    &mut o,
                    &[
                        ("repeat_count", lp.repeat_count as i64),
                        ("start_index", lp.start_index as i64),
                    ],
                );
                j_set(&mut o, "span_ids", j_str_arr(&lp.span_ids));
                arr.push(JsonValue::Object(o));
            }
            let mut m = BTreeMap::new();
            j_set(&mut m, "loops", JsonValue::Array(arr));
            Ok(JsonValue::Object(m))
        }
        "kv_cache_stats" => Ok(kv_cache_stats_to_json(&db.kv_cache_stats())),
        "dedup_stats" => Ok(dedup_stats_to_json(&db.dedup_stats())),
        "query_sql" => {
            let qr = db.query_sql(j_str_req(req, "sql")?)?;
            let row_count = qr.rows.len();
            let mut m = BTreeMap::new();
            j_set(&mut m, "columns", j_str_arr(&qr.columns));
            j_set(
                &mut m,
                "rows",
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
            if let Some(limit) = j_strict_opt_usize(req, "max_store_bytes")? {
                db.set_max_store_bytes(limit)?;
            }
            let enabled = obj.get("enabled").and_then(JsonValue::as_bool).unwrap_or(true);
            db.enable_wal(enabled);
            if obj.get("bind_identity").and_then(JsonValue::as_bool) == Some(true) {
                db.bind_wal_identity();
            }
            if let Some(sync) = obj.get("sync").and_then(JsonValue::as_bool) {
                db.set_wal_sync(sync);
            }
            if obj.contains_key("checkpoint_threshold_bytes")
                && !matches!(obj.get("checkpoint_threshold_bytes"), Some(JsonValue::Null))
            {
                let thresh = opt_usize_checked(
                    obj,
                    "checkpoint_threshold_bytes",
                    DEFAULT_WAL_CHECKPOINT_THRESHOLD_BYTES,
                )?;
                db.set_wal_checkpoint_threshold(thresh);
            }
            Ok(db.wal_stats().to_json())
        }
        "wal_stats" => Ok(db.wal_stats().to_json()),
        "export_wal_bytes" => {
            let wal = db.export_wal_bytes()?;
            let mut m = BTreeMap::new();
            j_int(&mut m, "bytes", wal.len() as i64);
            j_str(&mut m, "data_b64", &base64_encode(&wal));
            j_set(&mut m, "wal_stats", db.wal_stats().to_json());
            Ok(JsonValue::Object(m))
        }
        "apply_wal_bytes" => {
            let bytes = base64_decode_bounded(j_str_req(req, "data_b64")?, MAX_EDGE_SNAPSHOT_BYTES)?;
            Ok(db.apply_wal_bytes(&bytes)?.to_json())
        }
        "checkpoint" => Ok(db.checkpoint()?.to_json()),
        "sync_manifest" => Ok(db.sync_manifest().to_json()),
        "build_sync_delta" => {
            let cursor = opt_usize_checked(obj, "cursor", 0)?;
            let (remote, legacy) = if let Some(manifest) = obj.get("remote_manifest") {
                (EdgeSyncManifest::from_json(manifest)?, false)
            } else if let Some(raw) = obj.get("remote_manifest_json").and_then(JsonValue::as_str) {
                (EdgeSyncManifest::from_json(&json::parse(raw)?)?, false)
            } else {
                // Older clients only know chunk hashes and a positional count.
                // Preserve their wire format without inferring any span presence.
                let _ = opt_usize_checked(obj, "since_span_count", 0)?;
                let mut manifest = EdgeSyncManifest::default();
                if let Some(arr) = obj
                    .get("remote_known_chunk_hashes")
                    .or_else(|| obj.get("known_chunk_hashes"))
                    .and_then(JsonValue::as_array)
                {
                    manifest.chunk_hashes.reserve(arr.len());
                    for item in arr {
                        if let Some(s) = item.as_str() {
                            manifest.chunk_hashes.push(s.to_owned());
                        }
                    }
                }
                (manifest, true)
            };
            let page = db.build_sync_page(&remote, cursor);
            page.check_page()?;
            if legacy && page.has_more && matches!(obj.get("cursor"), None | Some(JsonValue::Null)) {
                return Err(inv_arg(
                    "sync requires multiple pages; pass remote_manifest or cursor",
                ));
            }
            Ok(page.to_json())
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
            let thresh = opt_usize_checked(
                obj,
                "checkpoint_threshold_bytes",
                DEFAULT_WAL_CHECKPOINT_THRESHOLD_BYTES,
            )?;
            let loaded = if let Some(raw_key) = db.encryption_key_copy() {
                let key = ZeroizeKey32::new(raw_key);
                let wal_path = TrajectEdgeDb::wal_path_for(path);
                TrajectEdgeDb::open_with_wal_encrypted_options(
                    path,
                    wal_path,
                    key.copy_out(),
                    sync,
                    thresh,
                )?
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
            let loaded = if let Some(raw_key) = db.encryption_key_copy() {
                let key = ZeroizeKey32::new(raw_key);
                TrajectEdgeDb::open_encrypted(path, key.copy_out())?
            } else {
                TrajectEdgeDb::open_file(path)?
            };
            *db = loaded;
            let mut m = BTreeMap::new();
            m.insert("ok".into(), JsonValue::Bool(true));
            m.insert("stats".into(), edge_stats_to_json(&db.stats()));
            Ok(JsonValue::Object(m))
        }
        #[cfg(not(target_arch = "wasm32"))]
        "flush_wal" | "sync_wal" => {
            db.sync_wal()?;
            let mut m = BTreeMap::new();
            m.insert("ok".into(), JsonValue::Bool(true));
            m.insert("wal_stats".into(), db.wal_stats().to_json());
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
        "flight_flush_clips" | "flight_close_completed_clips" => {
            let flushed = if op == "flight_flush_clips" {
                db.flight_flush_clips()?
            } else {
                let now = j_strict_opt_i64(req, "now_ms")?
                    .ok_or_else(|| inv_arg("missing integer 'now_ms'"))?;
                db.flight_close_completed_clips(now)?
            };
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
        let sample = f as f32;
        if !sample.is_finite() {
            return Err(inv_arg("f32 array elements must be finite"));
        }
        out.push(sample);
    }
    Ok(out)
}

#[inline(never)]
fn hits_to_json(hits: Vec<EdgeSearchHit>) -> JsonValue {
    let mut arr = Vec::with_capacity(hits.len());
    for h in hits {
        let mut o = BTreeMap::new();
        j_strs(
            &mut o,
            &[("id", &h.id), ("kind", &h.kind), ("namespace", &h.namespace)],
        );
        j_f64(&mut o, "score", h.score);
        j_set(&mut o, "text", h.text.map_or(JsonValue::Null, JsonValue::String));
        j_set(&mut o, "metadata", JsonValue::Object(h.metadata));
        arr.push(JsonValue::Object(o));
    }
    let mut m = BTreeMap::new();
    j_set(&mut m, "hits", JsonValue::Array(arr));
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
    j_f64s(
        &mut m,
        &[
            ("compression_dedup_ratio", kv.compression_dedup_ratio),
            ("kv_cache_reuse_ratio", kv.kv_cache_reuse_ratio),
        ],
    );
    let mut cliffs = Vec::with_capacity(kv.cache_bust_cliffs.len());
    for c in &kv.cache_bust_cliffs {
        let mut co = BTreeMap::new();
        j_strs(&mut co, &[("trace_id", &c.trace_id), ("span_id", &c.span_id)]);
        j_ints(
            &mut co,
            &[
                ("turn_index", c.turn_index as i64),
                ("total_turns", c.total_turns as i64),
                ("busted_tokens_est", c.busted_tokens_est as i64),
            ],
        );
        j_f64s(
            &mut co,
            &[
                ("previous_reuse_ratio", c.previous_reuse_ratio),
                ("current_reuse_ratio", c.current_reuse_ratio),
            ],
        );
        cliffs.push(JsonValue::Object(co));
    }
    j_set(&mut m, "cache_bust_cliffs", JsonValue::Array(cliffs));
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
            ("sensor_frames_trimmed_on_load", s.sensor_frames_trimmed_on_load as i64),
        ],
    );
    j_set(&mut m, "kv_cache", kv_cache_stats_to_json(&s.kv_cache));
    j_set(&mut m, "dedup", dedup_stats_to_json(&s.dedup));
    JsonValue::Object(m)
}

// ── Zero-Dependency Android / JVM JNI C-ABI Exports (Native Non-WASM Only) ───────────────────────

/// Pure-Rust zero-dependency JNI bridge implementing the exact standard `JNINativeInterface_`
/// vtable layout from JDK / Android NDK `jni.h` and exporting every
/// `Java_ai_futureagi_trajectdb_TrajectEdge_native*` symbol directly from `libtrajectdb`.
///
/// Gated under `#[cfg(not(target_arch = "wasm32"))]` so it adds **0 bytes** to `trajectdb.wasm`.
#[cfg(not(target_arch = "wasm32"))]
#[allow(non_snake_case)]
pub mod jni {
    use super::*;
    use std::collections::HashMap;
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicI64, Ordering};
    use std::sync::{Arc, OnceLock};

    pub type JBoolean = u8;
    pub type JByte = i8;
    pub type JChar = u16;
    pub type JInt = i32;
    pub type JSize = i32;
    pub type JLong = i64;
    pub type JObject = *mut c_void;
    pub type JClass = JObject;
    pub type JString = JObject;
    pub type JArray = JObject;
    pub type JByteArray = JObject;
    pub type JNIEnv = *mut *const JniNativeInterface;

    /// JNI `Release<PrimitiveType>ArrayElements` mode: free copy buffer without copying back.
    pub const JNI_ABORT: JInt = 2;

    /// Exact ABI layout of `struct JNINativeInterface_` from standard JDK / Android NDK `jni.h`
    /// up to slot 228 (`ExceptionCheck`, JNI 1.2+), yielding 229 pointers valid across ALL Android
    /// ART and JDK 8–25 runtimes without over-sizing UB.
    #[repr(C)]
    pub struct JniNativeInterface {
        pub _reserved: [*const c_void; 4],
        /// Slot 4: `jint (*GetVersion)(JNIEnv *env)`
        pub get_version: Option<unsafe extern "system" fn(JNIEnv) -> JInt>,
        pub _pad_5: *const c_void,
        /// Slot 6: `jclass (*FindClass)(JNIEnv *env, const char *name)`
        pub find_class: Option<unsafe extern "system" fn(JNIEnv, *const c_char) -> JClass>,
        pub _pad_7_13: [*const c_void; 7],
        /// Slot 14: `jint (*ThrowNew)(JNIEnv *env, jclass clazz, const char *msg)`
        pub throw_new: Option<unsafe extern "system" fn(JNIEnv, JClass, *const c_char) -> JInt>,
        /// Slot 15: `jthrowable (*ExceptionOccurred)(JNIEnv *env)`
        pub exception_occurred: Option<unsafe extern "system" fn(JNIEnv) -> JObject>,
        pub _pad_16: *const c_void,
        /// Slot 17: `void (*ExceptionClear)(JNIEnv *env)`
        pub exception_clear: Option<unsafe extern "system" fn(JNIEnv)>,
        pub _pad_18_162: [*const c_void; 145],
        /// Slot 163: `jstring (*NewString)(JNIEnv *env, const jchar *unicodeChars, jsize len)`
        pub new_string: Option<unsafe extern "system" fn(JNIEnv, *const JChar, JSize) -> JString>,
        /// Slot 164: `jsize (*GetStringLength)(JNIEnv *env, jstring string)`
        pub get_string_length: Option<unsafe extern "system" fn(JNIEnv, JString) -> JSize>,
        /// Slot 165: `const jchar *(*GetStringChars)(JNIEnv *env, jstring string, jboolean *isCopy)`
        pub get_string_chars:
            Option<unsafe extern "system" fn(JNIEnv, JString, *mut JBoolean) -> *const JChar>,
        /// Slot 166: `void (*ReleaseStringChars)(JNIEnv *env, jstring string, const jchar *chars)`
        pub release_string_chars:
            Option<unsafe extern "system" fn(JNIEnv, JString, *const JChar)>,
        /// Slot 167: `jstring (*NewStringUTF)(JNIEnv *env, const char *utf)`
        pub new_string_utf: Option<unsafe extern "system" fn(JNIEnv, *const c_char) -> JString>,
        /// Slot 168: `jsize (*GetStringUTFLength)(JNIEnv *env, jstring str)`
        pub get_string_utf_length: Option<unsafe extern "system" fn(JNIEnv, JString) -> JSize>,
        /// Slot 169: `const char *(*GetStringUTFChars)(JNIEnv *env, jstring str, jboolean *isCopy)`
        pub get_string_utf_chars:
            Option<unsafe extern "system" fn(JNIEnv, JString, *mut JBoolean) -> *const c_char>,
        /// Slot 170: `void (*ReleaseStringUTFChars)(JNIEnv *env, jstring str, const char *chars)`
        pub release_string_utf_chars:
            Option<unsafe extern "system" fn(JNIEnv, JString, *const c_char)>,
        /// Slot 171: `jsize (*GetArrayLength)(JNIEnv *env, jarray array)`
        pub get_array_length: Option<unsafe extern "system" fn(JNIEnv, JArray) -> JSize>,
        pub _pad_172_175: [*const c_void; 4],
        /// Slot 176: `jbyteArray (*NewByteArray)(JNIEnv *env, jsize len)`
        pub new_byte_array: Option<unsafe extern "system" fn(JNIEnv, JSize) -> JByteArray>,
        pub _pad_177_183: [*const c_void; 7],
        /// Slot 184: `jbyte *(*GetByteArrayElements)(JNIEnv *env, jbyteArray array, jboolean *isCopy)`
        pub get_byte_array_elements:
            Option<unsafe extern "system" fn(JNIEnv, JByteArray, *mut JBoolean) -> *mut JByte>,
        pub _pad_185_191: [*const c_void; 7],
        /// Slot 192: `void (*ReleaseByteArrayElements)(JNIEnv *env, jbyteArray array, jbyte *elems, jint mode)`
        pub release_byte_array_elements:
            Option<unsafe extern "system" fn(JNIEnv, JByteArray, *mut JByte, JInt)>,
        pub _pad_193_199: [*const c_void; 7],
        /// Slot 200: `void (*GetByteArrayRegion)(JNIEnv *env, jbyteArray array, jsize start, jsize len, jbyte *buf)`
        pub get_byte_array_region:
            Option<unsafe extern "system" fn(JNIEnv, JByteArray, JSize, JSize, *mut JByte)>,
        pub _pad_201_207: [*const c_void; 7],
        /// Slot 208: `void (*SetByteArrayRegion)(JNIEnv *env, jbyteArray array, jsize start, jsize len, const jbyte *buf)`
        pub set_byte_array_region:
            Option<unsafe extern "system" fn(JNIEnv, JByteArray, JSize, JSize, *const JByte)>,
        pub _pad_209_227: [*const c_void; 19],
        /// Slot 228: `jboolean (*ExceptionCheck)(JNIEnv *env)`
        pub exception_check: Option<unsafe extern "system" fn(JNIEnv) -> JBoolean>,
    }

    impl JniNativeInterface {
        /// Construct a zero-initialized `JNINativeInterface_` vtable (useful for mock JNI harnesses).
        pub const fn zeroed() -> Self {
            Self {
                _reserved: [ptr::null(); 4],
                get_version: None,
                _pad_5: ptr::null(),
                find_class: None,
                _pad_7_13: [ptr::null(); 7],
                throw_new: None,
                exception_occurred: None,
                _pad_16: ptr::null(),
                exception_clear: None,
                _pad_18_162: [ptr::null(); 145],
                new_string: None,
                get_string_length: None,
                get_string_chars: None,
                release_string_chars: None,
                new_string_utf: None,
                get_string_utf_length: None,
                get_string_utf_chars: None,
                release_string_utf_chars: None,
                get_array_length: None,
                _pad_172_175: [ptr::null(); 4],
                new_byte_array: None,
                _pad_177_183: [ptr::null(); 7],
                get_byte_array_elements: None,
                _pad_185_191: [ptr::null(); 7],
                release_byte_array_elements: None,
                _pad_193_199: [ptr::null(); 7],
                get_byte_array_region: None,
                _pad_201_207: [ptr::null(); 7],
                set_byte_array_region: None,
                _pad_209_227: [ptr::null(); 19],
                exception_check: None,
            }
        }
    }

    // Compile-time ABI verification against standard JDK / Android NDK `jni.h` slot offsets!
    const _: () = {
        const P: usize = std::mem::size_of::<*const c_void>();
        assert!(std::mem::offset_of!(JniNativeInterface, get_version) == 4 * P);
        assert!(std::mem::offset_of!(JniNativeInterface, find_class) == 6 * P);
        assert!(std::mem::offset_of!(JniNativeInterface, throw_new) == 14 * P);
        assert!(std::mem::offset_of!(JniNativeInterface, exception_occurred) == 15 * P);
        assert!(std::mem::offset_of!(JniNativeInterface, exception_clear) == 17 * P);
        assert!(std::mem::offset_of!(JniNativeInterface, new_string) == 163 * P);
        assert!(std::mem::offset_of!(JniNativeInterface, get_string_length) == 164 * P);
        assert!(std::mem::offset_of!(JniNativeInterface, get_string_chars) == 165 * P);
        assert!(std::mem::offset_of!(JniNativeInterface, release_string_chars) == 166 * P);
        assert!(std::mem::offset_of!(JniNativeInterface, new_string_utf) == 167 * P);
        assert!(std::mem::offset_of!(JniNativeInterface, get_string_utf_length) == 168 * P);
        assert!(std::mem::offset_of!(JniNativeInterface, get_string_utf_chars) == 169 * P);
        assert!(std::mem::offset_of!(JniNativeInterface, release_string_utf_chars) == 170 * P);
        assert!(std::mem::offset_of!(JniNativeInterface, get_array_length) == 171 * P);
        assert!(std::mem::offset_of!(JniNativeInterface, new_byte_array) == 176 * P);
        assert!(std::mem::offset_of!(JniNativeInterface, get_byte_array_elements) == 184 * P);
        assert!(std::mem::offset_of!(JniNativeInterface, release_byte_array_elements) == 192 * P);
        assert!(std::mem::offset_of!(JniNativeInterface, get_byte_array_region) == 200 * P);
        assert!(std::mem::offset_of!(JniNativeInterface, set_byte_array_region) == 208 * P);
        assert!(std::mem::offset_of!(JniNativeInterface, exception_check) == 228 * P);
        assert!(std::mem::size_of::<JniNativeInterface>() == 229 * P);
    };

    /// RAII `Drop`-based volatile-zeroization guard for heap `Vec<u8>` secrets (raw keys, salts).
    struct ZeroizeVec(Vec<u8>);

    impl Drop for ZeroizeVec {
        fn drop(&mut self) {
            xchacha20::zeroize_bytes(&mut self.0);
        }
    }

    /// RAII `Drop`-based volatile-zeroization guard for heap `String` secrets (hex keys, passphrases).
    struct ZeroizeString(String);

    impl Drop for ZeroizeString {
        fn drop(&mut self) {
            // SAFETY: overwriting UTF-8 buffer with 0x00 preserves valid UTF-8.
            unsafe { xchacha20::zeroize_bytes(self.0.as_bytes_mut()) };
        }
    }

    // Thread-safe opaque JNI handle registry: guarantees forged, zero, negative, or already-closed
    // Java `long` handles NEVER cause use-after-free or invalid pointer dereferences.
    static JNI_NEXT_HANDLE: AtomicI64 = AtomicI64::new(1);
    static JNI_HANDLES: OnceLock<Mutex<HashMap<JLong, Arc<Mutex<TrajectEdgeDb>>>>> =
        OnceLock::new();

    fn handle_table() -> &'static Mutex<HashMap<JLong, Arc<Mutex<TrajectEdgeDb>>>> {
        JNI_HANDLES.get_or_init(|| Mutex::new(HashMap::new()))
    }

    fn insert_handle(db: TrajectEdgeDb) -> Result<JLong> {
        let mut map = handle_table().lock().map_err(|_| lock_poisoned())?;
        let mut id = JNI_NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
        while id <= 0 || map.contains_key(&id) {
            id = JNI_NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
            if id <= 0 {
                JNI_NEXT_HANDLE.store(1, Ordering::Relaxed);
                id = JNI_NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
            }
        }
        map.insert(id, Arc::new(Mutex::new(db)));
        Ok(id)
    }

    fn lookup_handle(handle: JLong) -> Result<Arc<Mutex<TrajectEdgeDb>>> {
        if handle <= 0 {
            return Err(inv_arg("invalid or closed JNI handle"));
        }
        let map = handle_table().lock().map_err(|_| lock_poisoned())?;
        map.get(&handle)
            .cloned()
            .ok_or_else(|| inv_arg("invalid or closed JNI handle"))
    }

    fn remove_handle(handle: JLong) {
        if handle <= 0 {
            return;
        }
        if let Ok(mut map) = handle_table().lock() {
            let _ = map.remove(&handle);
        }
    }

    /// Return the current number of active JNI handles (useful for leak detection in tests).
    pub fn active_handle_count() -> usize {
        handle_table().lock().map(|m| m.len()).unwrap_or(0)
    }

    unsafe fn jni_vtable<'a>(env: JNIEnv) -> Result<&'a JniNativeInterface> {
        if env.is_null() {
            return Err(inv_arg("JNIEnv pointer is null"));
        }
        // SAFETY: caller guarantees `env` is a valid non-null `JNIEnv*` pointing to a vtable pointer.
        let vtable_ptr = unsafe { *env };
        if vtable_ptr.is_null() {
            return Err(inv_arg("JNIEnv function table pointer is null"));
        }
        // SAFETY: `vtable_ptr` points to an active `JNINativeInterface_` for the JNI call duration.
        Ok(unsafe { &*vtable_ptr })
    }

    struct JniStringCharsGuard {
        env: JNIEnv,
        jstr: JString,
        chars: *const JChar,
        release: unsafe extern "system" fn(JNIEnv, JString, *const JChar),
    }

    impl Drop for JniStringCharsGuard {
        fn drop(&mut self) {
            if !self.chars.is_null() {
                // SAFETY: `self.chars` was returned by `GetStringChars` for `(env, jstr)`.
                unsafe { (self.release)(self.env, self.jstr, self.chars) };
            }
        }
    }

    /// Read an optional JNI `jstring` safely via UTF-16 (`GetStringLength` -> bounds check ->
    /// `GetStringChars` -> `String::from_utf16` -> `ReleaseStringChars`).
    ///
    /// Immune to Modified UTF-8 (`MUTF-8`) `SIGABRT` crashes on Android ART & JVM with 4-byte
    /// 4-byte UTF-8 symbols and checks `GetStringLength <= max_len` BEFORE pinning or copying!
    unsafe fn read_jstring_opt(
        env: JNIEnv,
        jstr: JString,
        max_len: usize,
    ) -> Result<Option<String>> {
        if jstr.is_null() {
            return Ok(None);
        }
        // SAFETY: Caller passes a valid `JNIEnv*` (or NULL, which `jni_vtable` rejects).
        let vt = unsafe { jni_vtable(env)? };
        let len_fn = vt
            .get_string_length
            .ok_or_else(|| inv_arg("JNIEnv.GetStringLength is null"))?;
        let get_fn = vt
            .get_string_chars
            .ok_or_else(|| inv_arg("JNIEnv.GetStringChars is null"))?;
        let rel_fn = vt
            .release_string_chars
            .ok_or_else(|| inv_arg("JNIEnv.ReleaseStringChars is null"))?;
        // SAFETY: `env` and non-null `jstr` are valid JNI handles for this call; `len_fn` comes from `env`'s vtable.
        let raw_len = unsafe { len_fn(env, jstr) };
        if raw_len < 0 {
            return Err(inv_arg("JNI string length is negative"));
        }
        let utf16_len = raw_len as usize;
        if utf16_len > max_len {
            return Err(too_large("JNI string input exceeds safety limit"));
        }
        if utf16_len == 0 {
            return Ok(Some(String::new()));
        }
        // SAFETY: `env` and non-null `jstr` are valid JNI handles; `isCopy` may be NULL per JNI spec.
        let chars = unsafe { get_fn(env, jstr, ptr::null_mut()) };
        if chars.is_null() {
            return Err(inv_arg("JNIEnv.GetStringChars returned null"));
        }
        let _guard = JniStringCharsGuard {
            env,
            jstr,
            chars,
            release: rel_fn,
        };
        // SAFETY: `chars` is valid for `utf16_len` UTF-16 code units until `_guard` drops.
        let units = unsafe { std::slice::from_raw_parts(chars, utf16_len) };
        let s = String::from_utf16(units)
            .map_err(|_| inv_arg("JNI string input contains invalid UTF-16 surrogate"))?;
        if s.len() > max_len {
            return Err(too_large("JNI string input exceeds safety limit"));
        }
        Ok(Some(s))
    }

    unsafe fn read_jstring_req(env: JNIEnv, jstr: JString, max_len: usize) -> Result<String> {
        // SAFETY: Caller guarantees `env` and `jstr` satisfy `read_jstring_opt`'s JNI preconditions.
        unsafe { read_jstring_opt(env, jstr, max_len)? }
            .ok_or_else(|| inv_arg("required JNI string argument is null"))
    }

    /// Construct a JNI `jstring` safely via UTF-16 (`NewString`), handling ALL valid Unicode
    /// including 4-byte UTF-8 symbols and CJK without MUTF-8 `SIGABRT` on Android ART!
    unsafe fn new_jstring(env: JNIEnv, s: &str) -> Result<JString> {
        // SAFETY: Caller passes a valid `JNIEnv*` (or NULL, which `jni_vtable` rejects).
        let vt = unsafe { jni_vtable(env)? };
        let new_fn = vt
            .new_string
            .ok_or_else(|| inv_arg("JNIEnv.NewString is null"))?;
        let utf16: Vec<u16> = s.encode_utf16().collect();
        if utf16.len() > JSize::MAX as usize {
            return Err(too_large("JNI string exceeds jsize limit"));
        }
        // SAFETY: `env` is a valid `JNIEnv*` and `utf16` stays alive with `utf16.len() <= JSize::MAX`.
        let out = unsafe { new_fn(env, utf16.as_ptr(), utf16.len() as JSize) };
        if out.is_null() {
            return Err(DbError::Io(std::io::Error::other(
                "JNIEnv.NewString returned null",
            )));
        }
        Ok(out)
    }

    struct JniByteArrayGuard {
        env: JNIEnv,
        arr: JByteArray,
        elems: *mut JByte,
        release: unsafe extern "system" fn(JNIEnv, JByteArray, *mut JByte, JInt),
    }

    impl Drop for JniByteArrayGuard {
        fn drop(&mut self) {
            if !self.elems.is_null() {
                // SAFETY: `self.elems` was returned by `GetByteArrayElements` for `(env, arr)`.
                unsafe { (self.release)(self.env, self.arr, self.elems, JNI_ABORT) };
            }
        }
    }

    unsafe fn read_jbyte_array_opt(
        env: JNIEnv,
        arr: JByteArray,
        max_len: usize,
    ) -> Result<Option<Vec<u8>>> {
        if arr.is_null() {
            return Ok(None);
        }
        // SAFETY: Caller passes a valid `JNIEnv*` (or NULL, which `jni_vtable` rejects).
        let vt = unsafe { jni_vtable(env)? };
        let len_fn = vt
            .get_array_length
            .ok_or_else(|| inv_arg("JNIEnv.GetArrayLength is null"))?;
        let get_fn = vt
            .get_byte_array_elements
            .ok_or_else(|| inv_arg("JNIEnv.GetByteArrayElements is null"))?;
        let rel_fn = vt
            .release_byte_array_elements
            .ok_or_else(|| inv_arg("JNIEnv.ReleaseByteArrayElements is null"))?;
        // SAFETY: `env` and non-null `arr` are valid JNI handles; `len_fn` comes from `env`'s vtable.
        let raw_len = unsafe { len_fn(env, arr) };
        if raw_len < 0 {
            return Err(inv_arg("JNI byte array length is negative"));
        }
        let len = raw_len as usize;
        if len > max_len {
            return Err(too_large("JNI byte array exceeds safety limit"));
        }
        if len == 0 {
            return Ok(Some(Vec::new()));
        }
        // SAFETY: `env` and non-null `arr` are valid JNI handles; `isCopy` may be NULL per JNI spec.
        let elems = unsafe { get_fn(env, arr, ptr::null_mut()) };
        if elems.is_null() {
            return Err(inv_arg("JNIEnv.GetByteArrayElements returned null"));
        }
        let _guard = JniByteArrayGuard {
            env,
            arr,
            elems,
            release: rel_fn,
        };
        // SAFETY: `elems` is valid for `len` bytes until `_guard` drops.
        let slice = unsafe { std::slice::from_raw_parts(elems as *const u8, len) };
        Ok(Some(slice.to_vec()))
    }

    unsafe fn new_jbyte_array(env: JNIEnv, bytes: &[u8]) -> Result<JByteArray> {
        if bytes.len() > JSize::MAX as usize {
            return Err(too_large("byte array exceeds JNI jsize limit"));
        }
        // SAFETY: Caller passes a valid `JNIEnv*` (or NULL, which `jni_vtable` rejects).
        let vt = unsafe { jni_vtable(env)? };
        let new_fn = vt
            .new_byte_array
            .ok_or_else(|| inv_arg("JNIEnv.NewByteArray is null"))?;
        let set_fn = vt
            .set_byte_array_region
            .ok_or_else(|| inv_arg("JNIEnv.SetByteArrayRegion is null"))?;
        let jlen = bytes.len() as JSize;
        // SAFETY: `env` is valid and `0 <= jlen <= JSize::MAX`.
        let arr = unsafe { new_fn(env, jlen) };
        if arr.is_null() {
            return Err(DbError::Io(std::io::Error::other(
                "JNIEnv.NewByteArray returned null",
            )));
        }
        if !bytes.is_empty() {
            // SAFETY: `arr` has capacity `jlen` and `bytes` has `jlen` readable bytes.
            unsafe { set_fn(env, arr, 0, jlen, bytes.as_ptr() as *const JByte) };
        }
        Ok(arr)
    }

    fn parse_key_32_guard(raw: &mut ZeroizeVec) -> Result<ZeroizeKey32> {
        let slice = raw.0.as_slice();
        if slice.len() == 32 {
            let mut key = [0u8; 32];
            key.copy_from_slice(slice);
            let guard = ZeroizeKey32::new(key);
            xchacha20::zeroize_bytes(&mut key);
            Ok(guard)
        } else if slice.len() == 64 {
            Ok(ZeroizeKey32::new(xchacha20::parse_key_hex_32(slice)?))
        } else {
            Err(inv_arg(
                "encryption key must be 32 raw bytes or 64 hex bytes",
            ))
        }
    }

    fn jni_wrap_jlong(f: impl FnOnce() -> Result<JLong>) -> JLong {
        clear_last_error();
        match catch_unwind(AssertUnwindSafe(f)) {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => {
                set_last_error(e.to_string());
                0
            }
            Err(_) => {
                set_last_error("panic in JNI FFI");
                0
            }
        }
    }

    fn jni_wrap_jint(f: impl FnOnce() -> Result<JInt>) -> JInt {
        clear_last_error();
        match catch_unwind(AssertUnwindSafe(f)) {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => {
                set_last_error(e.to_string());
                -1
            }
            Err(_) => {
                set_last_error("panic in JNI FFI");
                -1
            }
        }
    }

    fn jni_wrap_jobj(f: impl FnOnce() -> Result<JObject>) -> JObject {
        clear_last_error();
        match catch_unwind(AssertUnwindSafe(f)) {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => {
                set_last_error(e.to_string());
                ptr::null_mut()
            }
            Err(_) => {
                set_last_error("panic in JNI FFI");
                ptr::null_mut()
            }
        }
    }

    /// JNI `ai.futureagi.trajectdb.TrajectEdge.nativeVersion() -> String`.
    ///
    /// # Safety
    /// `env` must be a valid `JNIEnv*` (or NULL, which safely returns NULL).
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_ai_futureagi_trajectdb_TrajectEdge_nativeVersion(
        env: JNIEnv,
        _clazz: JClass,
    ) -> JString {
        jni_wrap_jobj(|| {
            let ver = concat!(env!("CARGO_PKG_VERSION"), "-edge");
            // SAFETY: Caller passes a valid `JNIEnv*` (or NULL, which `new_jstring` rejects).
            unsafe { new_jstring(env, ver) }
        })
    }

    /// JNI `ai.futureagi.trajectdb.TrajectEdge.nativeLastError() -> String?`.
    /// Does NOT clear the stored last-error message before reading it.
    ///
    /// # Safety
    /// `env` must be a valid `JNIEnv*` (or NULL, which safely returns NULL).
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_ai_futureagi_trajectdb_TrajectEdge_nativeLastError(
        env: JNIEnv,
        _clazz: JClass,
    ) -> JString {
        match catch_unwind(AssertUnwindSafe(|| -> Result<JString> {
            let err_opt = EDGE_LAST_ERROR
                .try_with(|slot| {
                    slot.try_borrow()
                        .ok()
                        .and_then(|g| g.as_ref().map(|c| c.to_string_lossy().into_owned()))
                })
                .unwrap_or(None);
            match err_opt {
                // SAFETY: Caller passes a valid `JNIEnv*` (or NULL, which `new_jstring` rejects).
                Some(msg) => unsafe { new_jstring(env, &msg) },
                None => Ok(ptr::null_mut()),
            }
        })) {
            Ok(Ok(obj)) => obj,
            _ => ptr::null_mut(),
        }
    }

    /// JNI `ai.futureagi.trajectdb.TrajectEdge.nativeOpen() -> long`.
    ///
    /// # Safety
    /// `env` may be any valid `JNIEnv*`.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_ai_futureagi_trajectdb_TrajectEdge_nativeOpen(
        _env: JNIEnv,
        _clazz: JClass,
    ) -> JLong {
        jni_wrap_jlong(|| insert_handle(TrajectEdgeDb::new()))
    }

    /// JNI `ai.futureagi.trajectdb.TrajectEdge.nativeOpenPersistent(path, keyHex, walSync, checkpointThresholdBytes) -> long`.
    /// Pass `key_hex == NULL` for plaintext persistence, or a 64-char hex 256-bit key for
    /// XChaCha20-Poly1305 encrypted (`TEDE` v1 + `TEWE` v1) persistence.
    ///
    /// # Safety
    /// `env` must be a valid `JNIEnv*`, `path` a valid `jstring`, and `key_hex` NULL or a valid `jstring`.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_ai_futureagi_trajectdb_TrajectEdge_nativeOpenPersistent(
        env: JNIEnv,
        _clazz: JClass,
        path: JString,
        key_hex: JString,
        wal_sync: JBoolean,
        checkpoint_threshold_bytes: JLong,
    ) -> JLong {
        jni_wrap_jlong(|| {
            if checkpoint_threshold_bytes < 0 {
                return Err(inv_arg("checkpoint_threshold_bytes must be >= 0"));
            }
            // SAFETY: Caller guarantees `env` is a valid `JNIEnv*` and `path` is a valid `jstring` or NULL.
            let path_str = unsafe { read_jstring_req(env, path, 65_536)? };
            if path_str.trim().is_empty() {
                return Err(inv_arg("persistent path must not be blank"));
            }
            // SAFETY: Caller guarantees `env` is valid and `key_hex` is a valid `jstring` or NULL.
            let key_hex_opt = unsafe { read_jstring_opt(env, key_hex, 256)? }.map(ZeroizeString);
            let thresh = if checkpoint_threshold_bytes == 0 {
                DEFAULT_WAL_CHECKPOINT_THRESHOLD_BYTES
            } else {
                usize::try_from(checkpoint_threshold_bytes)
                    .map_err(|_| inv_arg("checkpoint_threshold_bytes overflows usize"))?
            };
            let sync = wal_sync != 0;
            let db = if let Some(ref kh) = key_hex_opt {
                let key = ZeroizeKey32::new(xchacha20::parse_key_hex_32(kh.0.as_bytes())?);
                let wal_path = TrajectEdgeDb::wal_path_for(&path_str);
                TrajectEdgeDb::open_with_wal_encrypted_options(
                    &path_str,
                    wal_path,
                    key.copy_out(),
                    sync,
                    thresh,
                )?
            } else {
                TrajectEdgeDb::open_persistent_with_options(&path_str, sync, thresh)?
            };
            insert_handle(db)
        })
    }

    /// JNI `ai.futureagi.trajectdb.TrajectEdge.nativeOpenPersistentKeyBytes(path, keyBytes, walSync, checkpointThresholdBytes) -> long`.
    /// Accepts `key_bytes == NULL` for plaintext persistence, or a 32-byte raw / 64-byte ASCII hex
    /// key `ByteArray` (never creating an immutable JVM `String` holding secret key material!).
    ///
    /// # Safety
    /// `env` must be a valid `JNIEnv*`, `path` a valid `jstring`, and `key_bytes` NULL or a valid `jbyteArray`.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_ai_futureagi_trajectdb_TrajectEdge_nativeOpenPersistentKeyBytes(
        env: JNIEnv,
        _clazz: JClass,
        path: JString,
        key_bytes: JByteArray,
        wal_sync: JBoolean,
        checkpoint_threshold_bytes: JLong,
    ) -> JLong {
        jni_wrap_jlong(|| {
            if checkpoint_threshold_bytes < 0 {
                return Err(inv_arg("checkpoint_threshold_bytes must be >= 0"));
            }
            // SAFETY: Caller guarantees `env` is valid and `path` is a valid `jstring` or NULL.
            let path_str = unsafe { read_jstring_req(env, path, 65_536)? };
            if path_str.trim().is_empty() {
                return Err(inv_arg("persistent path must not be blank"));
            }
            // SAFETY: Caller guarantees `env` is valid and `key_bytes` is a valid `jbyteArray` or NULL.
            let mut key_raw_opt =
                unsafe { read_jbyte_array_opt(env, key_bytes, 128)? }.map(ZeroizeVec);
            let thresh = if checkpoint_threshold_bytes == 0 {
                DEFAULT_WAL_CHECKPOINT_THRESHOLD_BYTES
            } else {
                usize::try_from(checkpoint_threshold_bytes)
                    .map_err(|_| inv_arg("checkpoint_threshold_bytes overflows usize"))?
            };
            let sync = wal_sync != 0;
            let db = if let Some(ref mut raw) = key_raw_opt {
                let key = parse_key_32_guard(raw)?;
                let wal_path = TrajectEdgeDb::wal_path_for(&path_str);
                TrajectEdgeDb::open_with_wal_encrypted_options(
                    &path_str,
                    wal_path,
                    key.copy_out(),
                    sync,
                    thresh,
                )?
            } else {
                TrajectEdgeDb::open_persistent_with_options(&path_str, sync, thresh)?
            };
            insert_handle(db)
        })
    }

    /// JNI `ai.futureagi.trajectdb.TrajectEdge.nativeClose(handle)`.
    /// Idempotent and safe to call with 0, negative, forged, or already-closed handles.
    ///
    /// # Safety
    /// Always memory-safe regardless of `handle` value.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_ai_futureagi_trajectdb_TrajectEdge_nativeClose(
        _env: JNIEnv,
        _clazz: JClass,
        handle: JLong,
    ) {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            remove_handle(handle);
        }));
    }

    /// JNI `ai.futureagi.trajectdb.TrajectEdge.nativeSetEncryptionKey(handle, keyBytes) -> int`.
    /// Accepts a 32-byte raw key or 64-byte ASCII hex key; returns `0` on success, `-1` on error.
    ///
    /// # Safety
    /// `env` must be a valid `JNIEnv*` and `key_bytes` a valid `jbyteArray` (or NULL, which fails closed).
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_ai_futureagi_trajectdb_TrajectEdge_nativeSetEncryptionKey(
        env: JNIEnv,
        _clazz: JClass,
        handle: JLong,
        key_bytes: JByteArray,
    ) -> JInt {
        jni_wrap_jint(|| {
            let db_arc = lookup_handle(handle)?;
            // SAFETY: Caller guarantees `env` is valid and `key_bytes` is a valid `jbyteArray` or NULL.
            let mut raw = ZeroizeVec(
                unsafe { read_jbyte_array_opt(env, key_bytes, 128)? }
                    .ok_or_else(|| inv_arg("encryption key byte array is null"))?,
            );
            let key = parse_key_32_guard(&mut raw)?;
            let mut db = db_arc.lock().map_err(|_| lock_poisoned())?;
            db.set_encryption_key(key.copy_out())?;
            Ok(0)
        })
    }

    /// JNI `ai.futureagi.trajectdb.TrajectEdge.nativeSetEncryptionPassphrase(handle, passphrase, salt) -> int`.
    /// Returns `0` on success, `-1` on error.
    ///
    /// # Safety
    /// `env` must be a valid `JNIEnv*`, `passphrase` a valid `jstring`, and `salt` a valid `jbyteArray`.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_ai_futureagi_trajectdb_TrajectEdge_nativeSetEncryptionPassphrase(
        env: JNIEnv,
        _clazz: JClass,
        handle: JLong,
        passphrase: JString,
        salt: JByteArray,
    ) -> JInt {
        jni_wrap_jint(|| {
            let db_arc = lookup_handle(handle)?;
            // SAFETY: Caller guarantees `env` is valid and `passphrase` is a valid `jstring` or NULL.
            let pass_str = ZeroizeString(unsafe { read_jstring_req(env, passphrase, 64 * 1024)? });
            // SAFETY: Caller guarantees `env` is valid and `salt` is a valid `jbyteArray` or NULL.
            let salt_bytes = ZeroizeVec(
                unsafe { read_jbyte_array_opt(env, salt, 64 * 1024)? }
                    .ok_or_else(|| inv_arg("encryption salt byte array is null"))?,
            );
            let mut db = db_arc.lock().map_err(|_| lock_poisoned())?;
            db.set_encryption_passphrase(&pass_str.0, &salt_bytes.0)?;
            Ok(0)
        })
    }

    /// JNI `ai.futureagi.trajectdb.TrajectEdge.nativeIsEncrypted(handle) -> int`.
    /// Returns `1` if encrypted, `0` if plaintext, `-1` on error.
    ///
    /// # Safety
    /// Always memory-safe regardless of `handle` value.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_ai_futureagi_trajectdb_TrajectEdge_nativeIsEncrypted(
        _env: JNIEnv,
        _clazz: JClass,
        handle: JLong,
    ) -> JInt {
        jni_wrap_jint(|| {
            let db_arc = lookup_handle(handle)?;
            let db = db_arc.lock().map_err(|_| lock_poisoned())?;
            Ok(JInt::from(db.is_encrypted()))
        })
    }

    /// JNI `ai.futureagi.trajectdb.TrajectEdge.nativeExecJson(handle, opJson) -> String?`.
    ///
    /// # Safety
    /// `env` must be a valid `JNIEnv*` and `op_json` a valid `jstring` (or NULL, which fails closed).
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_ai_futureagi_trajectdb_TrajectEdge_nativeExecJson(
        env: JNIEnv,
        _clazz: JClass,
        handle: JLong,
        op_json: JString,
    ) -> JString {
        jni_wrap_jobj(|| {
            let db_arc = lookup_handle(handle)?;
            // SAFETY: Caller guarantees `env` is valid and `op_json` is a valid `jstring` or NULL.
            let req_str = unsafe { read_jstring_req(env, op_json, MAX_EDGE_SNAPSHOT_BYTES)? };
            let req_val = json::parse(&req_str)?;
            let mut db = db_arc.lock().map_err(|_| lock_poisoned())?;
            let out_val = dispatch_json_op(&mut db, &req_val)?;
            let out_str = out_val.to_canonical_string();
            // SAFETY: Caller guarantees `env` is a valid live `JNIEnv*` for this JNI call (`new_jstring` checks null pointers).
            unsafe { new_jstring(env, &out_str) }
        })
    }

    /// JNI `ai.futureagi.trajectdb.TrajectEdge.nativeApplySyncDelta(handle, deltaJson) -> String?`.
    /// Parses `deltaJson` directly as an `EdgeSyncDelta` without going through `dispatch_json_op`,
    /// blocking any JSON-injection op-hijack payload.
    ///
    /// # Safety
    /// `env` must be a valid `JNIEnv*` and `delta_json` a valid `jstring`.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_ai_futureagi_trajectdb_TrajectEdge_nativeApplySyncDelta(
        env: JNIEnv,
        _clazz: JClass,
        handle: JLong,
        delta_json: JString,
    ) -> JString {
        jni_wrap_jobj(|| {
            let db_arc = lookup_handle(handle)?;
            // SAFETY: Caller guarantees `env` is valid and `delta_json` is a valid `jstring` or NULL.
            let raw = unsafe { read_jstring_req(env, delta_json, MAX_EDGE_SNAPSHOT_BYTES)? };
            let val = json::parse(&raw)?;
            let delta = EdgeSyncDelta::from_json(&val)?;
            let mut db = db_arc.lock().map_err(|_| lock_poisoned())?;
            let out_str = db.apply_sync_delta(&delta)?.to_json().to_canonical_string();
            // SAFETY: Caller guarantees `env` is a valid live `JNIEnv*` for this JNI call (`new_jstring` checks null pointers).
            unsafe { new_jstring(env, &out_str) }
        })
    }

    /// JNI `ai.futureagi.trajectdb.TrajectEdge.nativeIngestSpan(handle, spanJson) -> String?`.
    /// Parses `spanJson` directly as a span without going through `dispatch_json_op`,
    /// blocking any JSON-injection op-hijack payload.
    ///
    /// # Safety
    /// `env` must be a valid `JNIEnv*` and `span_json` a valid `jstring`.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_ai_futureagi_trajectdb_TrajectEdge_nativeIngestSpan(
        env: JNIEnv,
        _clazz: JClass,
        handle: JLong,
        span_json: JString,
    ) -> JString {
        jni_wrap_jobj(|| {
            let db_arc = lookup_handle(handle)?;
            // SAFETY: Caller guarantees `env` is valid and `span_json` is a valid `jstring` or NULL.
            let raw = unsafe { read_jstring_req(env, span_json, MAX_EDGE_SNAPSHOT_BYTES)? };
            let val = json::parse(&raw)?;
            let span = parse_span_from_json(&val)?;
            let mut db = db_arc.lock().map_err(|_| lock_poisoned())?;
            let out_str = ingest_span_ack(&mut db, span)?.to_canonical_string();
            // SAFETY: Caller guarantees `env` is a valid live `JNIEnv*` for this JNI call (`new_jstring` checks null pointers).
            unsafe { new_jstring(env, &out_str) }
        })
    }

    /// JNI `ai.futureagi.trajectdb.TrajectEdge.nativeSaveSnapshot(handle) -> byte[]?`.
    ///
    /// # Safety
    /// `env` must be a valid `JNIEnv*`.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_ai_futureagi_trajectdb_TrajectEdge_nativeSaveSnapshot(
        env: JNIEnv,
        _clazz: JClass,
        handle: JLong,
    ) -> JByteArray {
        jni_wrap_jobj(|| {
            let db_arc = lookup_handle(handle)?;
            let db = db_arc.lock().map_err(|_| lock_poisoned())?;
            let bytes = db.to_bytes()?;
            // SAFETY: Caller passes a valid `JNIEnv*` (or NULL, which `new_jbyte_array` rejects).
            unsafe { new_jbyte_array(env, &bytes) }
        })
    }

    /// JNI `ai.futureagi.trajectdb.TrajectEdge.nativeLoadSnapshot(snapshotBytes, keyBytes) -> long`.
    /// Pass `key_bytes == NULL` for plaintext `.tedge` snapshots, or 32 raw bytes / 64 hex bytes
    /// for encrypted `TEDE` v1 snapshots. Fails closed on missing/wrong key or tampered data.
    ///
    /// # Safety
    /// `env` must be a valid `JNIEnv*`, `snapshot_bytes` a valid `jbyteArray`, and `key_bytes` NULL
    /// or a valid `jbyteArray`.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_ai_futureagi_trajectdb_TrajectEdge_nativeLoadSnapshot(
        env: JNIEnv,
        _clazz: JClass,
        snapshot_bytes: JByteArray,
        key_bytes: JByteArray,
    ) -> JLong {
        jni_wrap_jlong(|| {
            // SAFETY: Caller guarantees `env` is valid and `snapshot_bytes` is a valid `jbyteArray` or NULL.
            let snap = unsafe {
                read_jbyte_array_opt(env, snapshot_bytes, MAX_EDGE_SNAPSHOT_BYTES + 1024)?
            }
            .ok_or_else(|| inv_arg("snapshot byte array is null"))?;
            if snap.is_empty() {
                return Err(inv_arg("snapshot byte array is empty"));
            }
            // SAFETY: Caller guarantees `env` is valid and `key_bytes` is a valid `jbyteArray` or NULL.
            let key_opt = if let Some(raw_vec) =
                unsafe { read_jbyte_array_opt(env, key_bytes, 128)? }
            {
                let mut raw = ZeroizeVec(raw_vec);
                Some(parse_key_32_guard(&mut raw)?)
            } else {
                None
            };
            let db = TrajectEdgeDb::from_snapshot_bytes_with_key(
                &snap,
                key_opt.as_ref().map(ZeroizeKey32::copy_out),
            )?;
            insert_handle(db)
        })
    }

    /// JNI `ai.futureagi.trajectdb.TrajectEdge.nativeFlushWal(handle) -> int`.
    /// Flushes and `sync_data()`s the active `.tedge.wal`. Returns `0` on success, `-1` on error.
    ///
    /// # Safety
    /// Always memory-safe regardless of `handle` value.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_ai_futureagi_trajectdb_TrajectEdge_nativeFlushWal(
        _env: JNIEnv,
        _clazz: JClass,
        handle: JLong,
    ) -> JInt {
        jni_wrap_jint(|| {
            let db_arc = lookup_handle(handle)?;
            let mut db = db_arc.lock().map_err(|_| lock_poisoned())?;
            db.sync_wal()?;
            Ok(0)
        })
    }

    /// JNI `ai.futureagi.trajectdb.TrajectEdge.nativeCompactionRecord(handle, requestJson) -> String?`.
    ///
    /// # Safety
    /// `env` must be a valid `JNIEnv*` and `request_json` a valid `jstring`.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_ai_futureagi_trajectdb_TrajectEdge_nativeCompactionRecord(
        env: JNIEnv,
        _clazz: JClass,
        handle: JLong,
        request_json: JString,
    ) -> JString {
        jni_wrap_jobj(|| {
            let db_arc = lookup_handle(handle)?;
            // SAFETY: Caller guarantees `env` is valid and `request_json` is a valid `jstring` or NULL.
            let req = unsafe { read_jstring_req(env, request_json, MAX_EDGE_SNAPSHOT_BYTES)? };
            let mut db = db_arc.lock().map_err(|_| lock_poisoned())?;
            let out = db.record_compaction_json(&req)?;
            // SAFETY: Caller guarantees `env` is a valid live `JNIEnv*` for this JNI call (`new_jstring` checks null pointers).
            unsafe { new_jstring(env, &out) }
        })
    }

    /// JNI `ai.futureagi.trajectdb.TrajectEdge.nativeCompactionRehydrate(handle, traceId, mode) -> String?`.
    ///
    /// # Safety
    /// `env` must be a valid `JNIEnv*`, `trace_id` and `mode` valid `jstring`s.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_ai_futureagi_trajectdb_TrajectEdge_nativeCompactionRehydrate(
        env: JNIEnv,
        _clazz: JClass,
        handle: JLong,
        trace_id: JString,
        mode: JString,
    ) -> JString {
        jni_wrap_jobj(|| {
            let db_arc = lookup_handle(handle)?;
            // SAFETY: Caller guarantees `env` is valid and `trace_id` is a valid `jstring` or NULL.
            let tid = unsafe { read_jstring_req(env, trace_id, 65_536)? };
            // SAFETY: Caller guarantees `env` is valid and `mode` is a valid `jstring` or NULL.
            let mode_str = unsafe { read_jstring_req(env, mode, 256)? };
            let db = db_arc.lock().map_err(|_| lock_poisoned())?;
            let out = db.rehydrate_compaction_json(&tid, &mode_str)?;
            // SAFETY: Caller guarantees `env` is a valid live `JNIEnv*` for this JNI call (`new_jstring` checks null pointers).
            unsafe { new_jstring(env, &out) }
        })
    }

    /// JNI `ai.futureagi.trajectdb.TrajectEdge.nativeCompactionAnalyze(handle, traceId) -> String?`.
    ///
    /// # Safety
    /// `env` must be a valid `JNIEnv*` and `trace_id` a valid `jstring`.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_ai_futureagi_trajectdb_TrajectEdge_nativeCompactionAnalyze(
        env: JNIEnv,
        _clazz: JClass,
        handle: JLong,
        trace_id: JString,
    ) -> JString {
        jni_wrap_jobj(|| {
            let db_arc = lookup_handle(handle)?;
            // SAFETY: Caller guarantees `env` is valid and `trace_id` is a valid `jstring` or NULL.
            let tid = unsafe { read_jstring_req(env, trace_id, 65_536)? };
            let db = db_arc.lock().map_err(|_| lock_poisoned())?;
            let out = db.analyze_compaction_json(&tid)?;
            // SAFETY: Caller guarantees `env` is a valid live `JNIEnv*` for this JNI call (`new_jstring` checks null pointers).
            unsafe { new_jstring(env, &out) }
        })
    }

    /// JNI `ai.futureagi.trajectdb.TrajectEdge.nativeFlightRecorderInit(handle, maxRingBytes, maxRingDurationMs) -> String?`.
    /// Configures bounded ring buffer caps and returns flight-recorder telemetry JSON.
    ///
    /// # Safety
    /// `env` must be a valid `JNIEnv*`.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_ai_futureagi_trajectdb_TrajectEdge_nativeFlightRecorderInit(
        env: JNIEnv,
        _clazz: JClass,
        handle: JLong,
        max_ring_bytes: JLong,
        max_ring_duration_ms: JLong,
    ) -> JString {
        jni_wrap_jobj(|| {
            if max_ring_bytes <= 0 || max_ring_duration_ms <= 0 {
                return Err(inv_arg(
                    "max_ring_bytes and max_ring_duration_ms must be > 0",
                ));
            }
            let ring_bytes = usize::try_from(max_ring_bytes)
                .map_err(|_| inv_arg("max_ring_bytes overflows usize"))?;
            let db_arc = lookup_handle(handle)?;
            let mut db = db_arc.lock().map_err(|_| lock_poisoned())?;
            db.configure_flight_recorder(ring_bytes, max_ring_duration_ms)?;
            let out = db.flight_recorder_stats_json();
            // SAFETY: Caller passes a valid `JNIEnv*` (or NULL, which `new_jstring` rejects).
            unsafe { new_jstring(env, &out) }
        })
    }

    /// JNI `ai.futureagi.trajectdb.TrajectEdge.nativeFlightRecorderRecordFrame(handle, frameJson) -> String?`.
    ///
    /// # Safety
    /// `env` must be a valid `JNIEnv*` and `frame_json` a valid `jstring`.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_ai_futureagi_trajectdb_TrajectEdge_nativeFlightRecorderRecordFrame(
        env: JNIEnv,
        _clazz: JClass,
        handle: JLong,
        frame_json: JString,
    ) -> JString {
        jni_wrap_jobj(|| {
            let db_arc = lookup_handle(handle)?;
            // SAFETY: Caller guarantees `env` is valid and `frame_json` is a valid `jstring` or NULL.
            let frame = unsafe { read_jstring_req(env, frame_json, MAX_EDGE_SNAPSHOT_BYTES)? };
            let mut db = db_arc.lock().map_err(|_| lock_poisoned())?;
            let out = db.flight_ingest_frame_json(&frame)?;
            // SAFETY: Caller guarantees `env` is a valid live `JNIEnv*` for this JNI call (`new_jstring` checks null pointers).
            unsafe { new_jstring(env, &out) }
        })
    }

    /// JNI `ai.futureagi.trajectdb.TrajectEdge.nativeFlightRecorderInstallPolicy(handle, policyJson) -> int`.
    /// Returns `0` on success, `-1` on integrity or anti-rollback failure.
    ///
    /// # Safety
    /// `env` must be a valid `JNIEnv*` and `policy_json` a valid `jstring`.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_ai_futureagi_trajectdb_TrajectEdge_nativeFlightRecorderInstallPolicy(
        env: JNIEnv,
        _clazz: JClass,
        handle: JLong,
        policy_json: JString,
    ) -> JInt {
        jni_wrap_jint(|| {
            let db_arc = lookup_handle(handle)?;
            // SAFETY: Caller guarantees `env` is valid and `policy_json` is a valid `jstring` or NULL.
            let policy = unsafe { read_jstring_req(env, policy_json, 4 * 1024 * 1024)? };
            let mut db = db_arc.lock().map_err(|_| lock_poisoned())?;
            let _ = db.deploy_flight_trigger_policy_json(&policy)?;
            Ok(0)
        })
    }

    /// JNI `ai.futureagi.trajectdb.TrajectEdge.nativeFlightRecorderPollUpload(handle, maxBytes) -> String?`.
    /// Drains a byte-budgeted priority batch of sealed `TDFR` v1 clips as JSON. Re-enqueues drained
    /// clips automatically if JVM string allocation fails so P0 safety clips are never lost.
    ///
    /// # Safety
    /// `env` must be a valid `JNIEnv*`.
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_ai_futureagi_trajectdb_TrajectEdge_nativeFlightRecorderPollUpload(
        env: JNIEnv,
        _clazz: JClass,
        handle: JLong,
        max_bytes: JLong,
    ) -> JString {
        jni_wrap_jobj(|| {
            if max_bytes < 0 {
                return Err(inv_arg("max_bytes must be >= 0"));
            }
            let budget = usize::try_from(max_bytes).unwrap_or(usize::MAX);
            let db_arc = lookup_handle(handle)?;
            let mut db = db_arc.lock().map_err(|_| lock_poisoned())?;
            let clips = db.flight_upload_mut().drain_upload_batch(budget);
            let out_json = frozen_clips_batch_to_json(&clips).to_canonical_string();
            // SAFETY: Caller passes a valid `JNIEnv*` (or NULL, which `new_jstring` rejects).
            match unsafe { new_jstring(env, &out_json) } {
                Ok(jstr) => Ok(jstr),
                Err(e) => {
                    for clip in clips {
                        let _ = db.flight_upload_mut().nack_upload(clip);
                    }
                    Err(e)
                }
            }
        })
    }

    /// JNI `ai.futureagi.trajectdb.TrajectEdge.nativeFlightRecorderAckUpload(handle, clipId) -> int`.
    /// Returns `1` if newly acknowledged, `0` if already acked / unknown, `-1` on error.
    ///
    /// # Safety
    /// `env` must be a valid `JNIEnv*` and `clip_id` a valid `jstring` (64-char hex BLAKE3 ID).
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_ai_futureagi_trajectdb_TrajectEdge_nativeFlightRecorderAckUpload(
        env: JNIEnv,
        _clazz: JClass,
        handle: JLong,
        clip_id: JString,
    ) -> JInt {
        jni_wrap_jint(|| {
            let db_arc = lookup_handle(handle)?;
            // SAFETY: Caller guarantees `env` is valid and `clip_id` is a valid `jstring` or NULL.
            let cid = unsafe { read_jstring_req(env, clip_id, 64)? };
            let mut db = db_arc.lock().map_err(|_| lock_poisoned())?;
            Ok(JInt::from(db.flight_ack_clip(&cid)?))
        })
    }

    /// JNI `ai.futureagi.trajectdb.TrajectEdge.nativeFlightRecorderNackUpload(handle, clipId) -> int`.
    /// Re-enqueues a drained in-flight clip after a transient network failure.
    /// Returns `1` if re-enqueued, `0` if not found / already acked, `-1` on error.
    ///
    /// # Safety
    /// `env` must be a valid `JNIEnv*` and `clip_id` a valid `jstring` (64-char hex BLAKE3 ID).
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_ai_futureagi_trajectdb_TrajectEdge_nativeFlightRecorderNackUpload(
        env: JNIEnv,
        _clazz: JClass,
        handle: JLong,
        clip_id: JString,
    ) -> JInt {
        jni_wrap_jint(|| {
            let db_arc = lookup_handle(handle)?;
            // SAFETY: Caller guarantees `env` is valid and `clip_id` is a valid `jstring` or NULL.
            let cid = unsafe { read_jstring_req(env, clip_id, 64)? };
            let mut db = db_arc.lock().map_err(|_| lock_poisoned())?;
            Ok(JInt::from(db.flight_nack_clip(&cid)?))
        })
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub use jni::*;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::edge::KV_CACHE_STATS_CALLS;
    use std::ffi::CStr;

    fn call_op(handle: *mut TrajectEdgeHandle, op_json: &str) -> JsonValue {
        // SAFETY: Test passes a live `handle` and valid UTF-8 `op_json` slice.
        let ptr = unsafe {
            traject_edge_exec_json(handle, op_json.as_ptr() as *const c_char, op_json.len())
        };
        // SAFETY: `traject_edge_last_error` returns NULL or a valid NUL-terminated thread-local C string.
        let last_err = unsafe {
            let e = traject_edge_last_error();
            if e.is_null() {
                None
            } else {
                Some(CStr::from_ptr(e).to_string_lossy().into_owned())
            }
        };
        assert!(!ptr.is_null(), "op failed: {last_err:?}");
        // SAFETY: `ptr` is a non-null NUL-terminated UTF-8 string returned by `traject_edge_exec_json`.
        let out = unsafe { CStr::from_ptr(ptr).to_str().unwrap().to_string() };
        // SAFETY: `ptr` was returned by `traject_edge_exec_json` and is freed once.
        unsafe { traject_edge_free_str(ptr) };
        json::parse(&out).unwrap()
    }

    fn call_op_err(handle: *mut TrajectEdgeHandle, op_json: &str) -> String {
        // SAFETY: Test passes a live `handle` and valid UTF-8 `op_json` slice.
        let ptr = unsafe {
            traject_edge_exec_json(handle, op_json.as_ptr() as *const c_char, op_json.len())
        };
        assert!(ptr.is_null(), "op must fail: {op_json}");
        last_error_text()
    }

    fn last_error_text() -> String {
        let e = traject_edge_last_error();
        assert!(!e.is_null(), "a failed call must set the last error");
        // SAFETY: `e` is a non-null NUL-terminated thread-local C string.
        unsafe { CStr::from_ptr(e) }.to_string_lossy().into_owned()
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn open_persistent_with_one_message(label: &str) -> (std::path::PathBuf, *mut TrajectEdgeHandle) {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir()
            .join(format!("edge_abi_{label}_{}_{stamp}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = JsonValue::String(dir.join("db.tedge").to_str().unwrap().into());
        let h = traject_edge_open();
        call_op(
            h,
            &format!(r#"{{"op":"open_persistent","path":{}}}"#, path.to_canonical_string()),
        );
        call_op(
            h,
            r#"{"op":"ingest_messages","trace_id":"t","messages":[{"role":"user","content":"hi"}]}"#,
        );
        (dir, h)
    }

    #[cfg(unix)]
    #[test]
    fn export_wal_bytes_reports_a_failed_read() {
        let (dir, h) = open_persistent_with_one_message("wal_read_error");
        let stats = call_op(h, r#"{"op":"wal_stats"}"#);
        let logged = stats.get("bytes_since_checkpoint").and_then(JsonValue::as_i64).unwrap();
        assert!(logged > 0);
        std::fs::remove_file(dir.join("db.tedge.wal")).unwrap();
        let err = call_op_err(h, r#"{"op":"export_wal_bytes"}"#);
        assert!(err.starts_with("I/O error"), "{err}");
        // SAFETY: `h` is live and closed once.
        unsafe { traject_edge_close(h) };
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn export_wal_bytes_after_checkpoint_is_ok_and_empty() {
        let (dir, h) = open_persistent_with_one_message("wal_empty");
        let first = call_op(h, r#"{"op":"export_wal_bytes"}"#);
        let logged = first
            .get("wal_stats")
            .and_then(|s| s.get("bytes_since_checkpoint"))
            .and_then(JsonValue::as_i64)
            .unwrap();
        assert!(logged > 0);
        assert_eq!(first.get("bytes").and_then(JsonValue::as_i64), Some(logged));
        call_op(h, r#"{"op":"checkpoint"}"#);
        let second = call_op(h, r#"{"op":"export_wal_bytes"}"#);
        assert_eq!(second.get("bytes").and_then(JsonValue::as_i64), Some(0));
        // SAFETY: `h` is live and closed once.
        unsafe { traject_edge_close(h) };
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn span_ack_does_not_build_kv_cache_stats() {
        let span = |n: u32| {
            format!(
                r#"{{"span_id":"s{n}","trace_id":"t","messages":[{{"role":"system","content":"first {n}"}},{{"role":"user","content":"go"}}]}}"#
            )
        };
        let h = traject_edge_open();
        for n in 1..=2 {
            call_op(h, &format!(r#"{{"op":"ingest_span","span":{}}}"#, span(n)));
        }
        let calls = KV_CACHE_STATS_CALLS.get();
        let third = span(3);
        let (mut out, mut out_len) = (ptr::null_mut(), 0usize);
        // SAFETY: `h` is live, `third` is readable for its length, and both out slots are writable.
        let rc = unsafe {
            traject_edge_ingest_span_json(
                h,
                third.as_ptr() as *const c_char,
                third.len(),
                &mut out,
                &mut out_len,
            )
        };
        assert_eq!(rc, 0);
        // SAFETY: `out` holds `out_len` readable bytes from the call above.
        let reply = unsafe { std::slice::from_raw_parts(out, out_len) }.to_vec();
        // SAFETY: the buffer came from the call above and is freed once with its length.
        unsafe { traject_edge_free_bytes(out, out_len) };
        assert_eq!(reply, br#"{"ok":true,"spans":3}"#);
        let reply = call_op(h, &format!(r#"{{"op":"ingest_span","span":{}}}"#, span(4)));
        assert_eq!(reply.to_canonical_string(), r#"{"ok":true,"spans":4}"#);
        assert_eq!(KV_CACHE_STATS_CALLS.get(), calls);
        let kv = call_op(h, r#"{"op":"kv_cache_stats"}"#);
        let cliffs = kv.get("cache_bust_cliffs").and_then(JsonValue::as_array).unwrap();
        assert_eq!(cliffs.len(), 3);
        // SAFETY: `h` is live and closed once.
        unsafe { traject_edge_close(h) };
    }

    #[test]
    fn failed_output_allocation_names_the_cause() {
        let h = traject_edge_open();
        call_op(
            h,
            r#"{"op":"ingest_messages","trace_id":"t","messages":[{"role":"user","content":"hi"}]}"#,
        );
        let mut len = 7usize;
        FAIL_NEXT_ALLOC.set(true);
        // SAFETY: `h` is live and `len` is writable.
        let buf = unsafe { traject_edge_save_bytes(h, &mut len) };
        assert!(buf.is_null());
        assert_eq!(len, 0);
        assert_eq!(
            last_error_text(),
            "Resource exhausted: out of memory allocating snapshot buffer"
        );

        let turn = r#"{"trace_id":"t","role":"user","content":"hi"}"#;
        let (mut out, mut out_len) = (ptr::null_mut(), 0usize);
        FAIL_NEXT_ALLOC.set(true);
        // SAFETY: `h` is live, `turn` is readable for its length, and both out slots are writable.
        let rc = unsafe {
            tdb_edge_compaction_record_json(
                h,
                turn.as_ptr() as *const c_char,
                turn.len(),
                &mut out,
                &mut out_len,
            )
        };
        assert_eq!(rc, -1);
        assert!(out.is_null());
        assert_eq!(
            last_error_text(),
            "Resource exhausted: out of memory allocating JSON response buffer"
        );
        // SAFETY: `h` is live and closed once.
        unsafe { traject_edge_close(h) };
    }

    #[test]
    fn prolly_children_refuses_more_than_256_distinct_hashes() {
        let h = traject_edge_open();
        call_op(
            h,
            r#"{"op":"ingest_messages","trace_id":"t","messages":[{"role":"user","content":"hi"}]}"#,
        );
        let summary = call_op(h, r#"{"op":"prolly_sync_summary"}"#);
        let root = summary.get("root_hash").and_then(JsonValue::as_str).unwrap().to_string();
        let direct = |hashes: &str| -> Option<JsonValue> {
            // SAFETY: `h` is live and `hashes` is readable for its length.
            let ptr = unsafe {
                traject_edge_prolly_children_json(h, hashes.as_ptr() as *const c_char, hashes.len())
            };
            if ptr.is_null() {
                return None;
            }
            // SAFETY: `ptr` is a non-null NUL-terminated string from the call above.
            let out = json::parse(unsafe { CStr::from_ptr(ptr) }.to_str().unwrap()).unwrap();
            // SAFETY: `ptr` was returned by the call above and is freed once.
            unsafe { traject_edge_free_str(ptr) };
            Some(out)
        };
        let list = |hashes: &[String]| {
            JsonValue::Array(hashes.iter().cloned().map(JsonValue::String).collect())
                .to_canonical_string()
        };
        let mut hashes: Vec<String> = (0..256).map(|i| format!("{i:064x}")).collect();
        let too_many = list(&[hashes.clone(), vec![root.clone()]].concat());
        assert!(direct(&too_many).is_none());
        assert!(last_error_text().contains("256"), "{}", last_error_text());
        let err = call_op_err(
            h,
            &format!(r#"{{"op":"prolly_children_for_hashes","parent_hashes":{too_many}}}"#),
        );
        assert!(err.contains("256"), "{err}");

        hashes[255] = root.clone();
        let repeated = [hashes.clone(), hashes[212..].to_vec()].concat();
        assert_eq!(repeated.len(), 300);
        for accepted in [&hashes, &repeated] {
            let reply = direct(&list(accepted)).expect("at most 256 distinct hashes");
            let nodes = reply.get("nodes").and_then(JsonValue::as_array).unwrap();
            assert_eq!(nodes.len(), 1);
            assert_eq!(nodes[0].get("hash").and_then(JsonValue::as_str), Some(root.as_str()));
        }
        // SAFETY: `h` is live and closed once.
        unsafe { traject_edge_close(h) };
    }

    #[test]
    fn test_c_abi_end_to_end_roundtrip() {
        // SAFETY: `traject_edge_version` returns a static NUL-terminated ASCII C string.
        let ver = unsafe { CStr::from_ptr(traject_edge_version()).to_str().unwrap() };
        assert!(ver.ends_with("-edge"));
        assert_eq!(traject_edge_ptr_size(), std::mem::size_of::<usize>());

        // Alloc/dealloc smoke test + pointer alignment guarantee for `*mut usize`
        let buf = traject_edge_alloc(std::mem::size_of::<usize>());
        assert!(!buf.is_null());
        assert_eq!((buf as usize) % std::mem::align_of::<usize>(), 0);
        // SAFETY: `buf` was allocated by `traject_edge_alloc` with `size_of::<usize>()` and freed once.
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
        // SAFETY: `h` is a live handle and `&mut out_len` is a valid writable `usize`.
        let bytes_ptr = unsafe { traject_edge_save_bytes(h, &mut out_len) };
        assert!(!bytes_ptr.is_null());
        assert!(out_len > 14);

        // Open a second handle from the saved bytes!
        // SAFETY: `bytes_ptr` is readable for `out_len` bytes from `traject_edge_save_bytes`.
        let h2 = unsafe { traject_edge_open_bytes(bytes_ptr, out_len) };
        assert!(!h2.is_null());
        // SAFETY: `bytes_ptr` and `h` are live FFI allocations freed once here.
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
        // SAFETY: `h2` is live and `b"{bad"` is readable for 4 bytes.
        let bad = unsafe { traject_edge_exec_json(h2, b"{bad".as_ptr() as *const c_char, 4) };
        assert!(bad.is_null());
        assert!(!traject_edge_last_error().is_null());

        // SAFETY: `validate_ffi_byte_slice` rejects `usize::MAX` before dereferencing the pointer.
        let huge_open = unsafe { traject_edge_open_bytes(b"x".as_ptr(), usize::MAX) };
        assert!(huge_open.is_null());
        // SAFETY: `validate_ffi_byte_slice` rejects `usize::MAX` before dereferencing the pointer.
        let huge_exec =
            unsafe { traject_edge_exec_json(h2, b"x".as_ptr() as *const c_char, usize::MAX) };
        assert!(huge_exec.is_null());

        // SAFETY: `h2` is a live handle closed once.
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
        req_delta.insert("remote_manifest".into(), m2);
        let delta = call_op(h1, &JsonValue::Object(req_delta).to_canonical_string());
        assert_eq!(delta.get("chunks").unwrap().as_array().unwrap().len(), 1);

        let mut req_apply = BTreeMap::new();
        req_apply.insert("op".into(), JsonValue::String("apply_sync_delta".into()));
        req_apply.insert("delta".into(), delta);
        let applied = call_op(h2, &JsonValue::Object(req_apply).to_canonical_string());
        assert_eq!(applied.get("spans_inserted").unwrap().as_i64(), Some(1));
        assert_eq!(applied.get("chunks_inserted").unwrap().as_i64(), Some(1));

        // SAFETY: `h1` and `h2` are live handles from `traject_edge_open` closed once.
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
        // SAFETY: `h1` is a live handle returned by `traject_edge_open`.
        let sum1_ptr = unsafe { traject_edge_prolly_summary_json(h1) };
        assert!(!sum1_ptr.is_null());
        // SAFETY: `sum1_ptr` is a non-null NUL-terminated UTF-8 string from the C-ABI export.
        let sum1_str = unsafe { CStr::from_ptr(sum1_ptr).to_str().unwrap().to_string() };
        // SAFETY: `sum1_ptr` was allocated by `traject_edge_prolly_summary_json` and freed once.
        unsafe { traject_edge_free_str(sum1_ptr) };
        let sum1 = json::parse(&sum1_str).unwrap();
        assert_eq!(sum1.get("total_items").and_then(JsonValue::as_i64), Some(7));
        assert_eq!(sum1.get("height").and_then(JsonValue::as_i64), Some(1));
        let root_hash = sum1.get("root_hash").and_then(JsonValue::as_str).unwrap().to_string();

        // 2. Direct C-ABI `traject_edge_prolly_children_json`
        let req_hashes = format!(r#"["{root_hash}"]"#);
        // SAFETY: `h1` is live and `req_hashes` is readable for `req_hashes.len()` bytes.
        let ch_ptr = unsafe {
            traject_edge_prolly_children_json(
                h1,
                req_hashes.as_ptr() as *const c_char,
                req_hashes.len(),
            )
        };
        assert!(!ch_ptr.is_null());
        // SAFETY: `ch_ptr` is a non-null NUL-terminated UTF-8 string from the C-ABI export.
        let ch_str = unsafe { CStr::from_ptr(ch_ptr).to_str().unwrap().to_string() };
        // SAFETY: `ch_ptr` was allocated by `traject_edge_prolly_children_json` and freed once.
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
        // SAFETY: `h1` is live and `keys_json` is readable for `keys_json.len()` bytes.
        let delta_ptr = unsafe {
            traject_edge_build_delta_for_keys_json(
                h1,
                keys_json.as_ptr() as *const c_char,
                keys_json.len(),
            )
        };
        assert!(!delta_ptr.is_null());
        // SAFETY: `delta_ptr` is a non-null NUL-terminated UTF-8 string from the C-ABI export.
        let delta_str = unsafe { CStr::from_ptr(delta_ptr).to_str().unwrap().to_string() };
        // SAFETY: `delta_ptr` was allocated by `traject_edge_build_delta_for_keys_json` and freed once.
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
        // SAFETY: NULL handle is explicitly accepted and rejected with NULL return.
        assert!(unsafe { traject_edge_prolly_summary_json(ptr::null_mut()) }.is_null());
        let bad_hex = r#"["not-a-valid-hex-hash"]"#;
        // SAFETY: `h1` is live and `bad_hex` is readable for `bad_hex.len()` bytes.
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

        // SAFETY: `h1` and `h2` are live handles from `traject_edge_open` closed once.
        unsafe {
            traject_edge_close(h1);
            traject_edge_close(h2);
        }
    }

    #[test]
    fn test_c_abi_xchacha20_encryption_exports_and_fail_closed() {
        // 1. Entropy seeding (valid 32B & invalid < 16B / null)
        let seed = [0xA5u8; 32];
        // SAFETY: `seed` is readable for 32 bytes; null/short inputs are rejected before reading.
        assert_eq!(unsafe { traject_edge_seed_entropy(seed.as_ptr(), seed.len()) }, 0);
        // SAFETY: NULL pointer is checked and rejected by `traject_edge_seed_entropy`.
        assert_eq!(unsafe { traject_edge_seed_entropy(ptr::null(), 32) }, -1);
        // SAFETY: `seed` has 32 bytes and length 8 is rejected before reading.
        assert_eq!(unsafe { traject_edge_seed_entropy(seed.as_ptr(), 8) }, -1);

        let h = traject_edge_open();
        assert!(!h.is_null());
        // SAFETY: `h` is a live handle.
        assert_eq!(unsafe { traject_edge_is_encrypted(h) }, 0);
        // SAFETY: NULL handle is checked and rejected with `-1`.
        assert_eq!(unsafe { traject_edge_is_encrypted(ptr::null_mut()) }, -1);

        // 2. Reject invalid hex length / non-hex chars
        assert_eq!(
            // SAFETY: `h` is live and `b"short"` is readable for 5 bytes.
            unsafe {
                traject_edge_set_encryption_key_hex(h, b"short".as_ptr() as *const c_char, 5)
            },
            -1
        );
        let bad_hex = "z".repeat(64);
        assert_eq!(
            // SAFETY: `h` is live and `bad_hex` is readable for 64 bytes.
            unsafe {
                traject_edge_set_encryption_key_hex(
                    h,
                    bad_hex.as_ptr() as *const c_char,
                    bad_hex.len(),
                )
            },
            -1
        );
        // SAFETY: `h` is a live handle.
        assert_eq!(unsafe { traject_edge_is_encrypted(h) }, 0);

        // 3. Set valid 64-char hex key, ingest secret canary, export encrypted TEDE snapshot
        let key_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let wrong_hex = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
        assert_eq!(
            // SAFETY: `h` is live and `key_hex` is readable for 64 bytes.
            unsafe {
                traject_edge_set_encryption_key_hex(
                    h,
                    key_hex.as_ptr() as *const c_char,
                    key_hex.len(),
                )
            },
            0
        );
        // SAFETY: `h` is a live handle.
        assert_eq!(unsafe { traject_edge_is_encrypted(h) }, 1);

        let _ = call_op(
            h,
            r#"{"op":"remember","id":"m-cabi-enc","user_id":"alice","content":"CABI_CANARY_XCHACHA_SECRET_9001","valid_from_ms":100,"importance":0.9}"#,
        );

        let mut out_len: usize = 0;
        // SAFETY: `h` is live and `&mut out_len` is a valid writable `usize`.
        let snap_ptr = unsafe { traject_edge_save_bytes(h, &mut out_len) };
        assert!(!snap_ptr.is_null());
        assert!(out_len > 48);
        // SAFETY: `snap_ptr` is readable for `out_len` bytes until freed below.
        let snap_slice = unsafe { std::slice::from_raw_parts(snap_ptr, out_len) };
        assert_eq!(&snap_slice[0..4], b"TEDE");
        assert!(
            !snap_slice
                .windows(b"CABI_CANARY_XCHACHA_SECRET_9001".len())
                .any(|w| w == b"CABI_CANARY_XCHACHA_SECRET_9001")
        );

        // 4. Open without key & with wrong key -> FAIL CLOSED (NULL)
        // SAFETY: `snap_ptr` is readable for `out_len` bytes.
        assert!(unsafe { traject_edge_open_bytes(snap_ptr, out_len) }.is_null());
        assert!(
            // SAFETY: `snap_ptr` is readable for `out_len` bytes and key is NULL with len 0.
            unsafe { traject_edge_from_snapshot_with_key_hex(snap_ptr, out_len, ptr::null(), 0) }
                .is_null()
        );
        // SAFETY: `snap_ptr` and `wrong_hex` are readable for their respective lengths.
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
        // SAFETY: `snap_ptr` and `key_hex` are readable for their respective lengths.
        let h_restored = unsafe {
            traject_edge_from_snapshot_with_key_hex(
                snap_ptr,
                out_len,
                key_hex.as_ptr() as *const c_char,
                key_hex.len(),
            )
        };
        assert!(!h_restored.is_null());
        // SAFETY: `h_restored` is a live handle.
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
            // SAFETY: `h_restored` is live and `pass`/`b"short"` are readable for their lengths.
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
            // SAFETY: `h_restored` is live and `pass`/`salt` are readable for their lengths.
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
        // SAFETY: `h_restored` is a live handle.
        assert_eq!(unsafe { traject_edge_is_encrypted(h_restored) }, 1);

        // SAFETY: `snap_ptr`, `h`, and `h_restored` are live FFI allocations freed once here.
        unsafe {
            traject_edge_free_bytes(snap_ptr, out_len);
            traject_edge_close(h);
            traject_edge_close(h_restored);
        }
    }

    /// Format level 2 through the C ABI: a snapshot sealed by a generated-salt passphrase opens
    /// with the passphrase alone, a wrong or missing passphrase fails closed, level 1 refuses a
    /// generated salt and out-of-range levels are refused, and the passphrase open refuses a
    /// level-1 snapshot, which carries no salt.
    #[test]
    fn test_c_abi_format_level_2_passphrase_round_trip() {
        let seed = [0x6Bu8; 32];
        // SAFETY: `seed` is readable for 32 bytes.
        assert_eq!(unsafe { traject_edge_seed_entropy(seed.as_ptr(), seed.len()) }, 0);
        let pass = "cabi-level2-passphrase";
        let pass_ptr = pass.as_ptr() as *const c_char;
        let h = traject_edge_open();
        assert!(!h.is_null());
        // SAFETY: `h` is a live handle.
        assert_eq!(unsafe { traject_edge_format_level(h) }, 1);
        assert_eq!(
            // SAFETY: `h` is live and `pass_ptr` is readable for `pass.len()` bytes.
            unsafe { traject_edge_set_encryption_passphrase_generated_salt(h, pass_ptr, pass.len()) },
            -1
        );
        // SAFETY: `h` is a live handle.
        assert_eq!(unsafe { traject_edge_set_format_level(h, 3) }, -1);
        // SAFETY: `h` is a live handle.
        assert_eq!(unsafe { traject_edge_set_format_level(h, 258) }, -1);
        // SAFETY: `h` is a live handle.
        assert_eq!(unsafe { traject_edge_format_level(h) }, 1);
        // SAFETY: `h` is a live handle.
        assert_eq!(unsafe { traject_edge_set_format_level(h, 2) }, 0);
        // SAFETY: `h` is a live handle.
        assert_eq!(unsafe { traject_edge_format_level(h) }, 2);
        let _ = call_op(
            h,
            r#"{"op":"remember","id":"m-cabi-l2","user_id":"alice","content":"CABI_LEVEL2_CANARY","valid_from_ms":100,"importance":0.9}"#,
        );
        assert_eq!(
            // SAFETY: `h` is live and `pass_ptr` is readable for `pass.len()` bytes.
            unsafe { traject_edge_set_encryption_passphrase_generated_salt(h, pass_ptr, pass.len()) },
            0
        );
        // SAFETY: `h` is a live handle.
        assert_eq!(unsafe { traject_edge_is_encrypted(h) }, 1);
        // Level 1 would store no salt, so it is refused while this key is active.
        // SAFETY: `h` is a live handle.
        assert_eq!(unsafe { traject_edge_set_format_level(h, 1) }, -1);

        let mut out_len: usize = 0;
        // SAFETY: `h` is live and `&mut out_len` is a valid writable `usize`.
        let snap_ptr = unsafe { traject_edge_save_bytes(h, &mut out_len) };
        assert!(!snap_ptr.is_null());
        let wrong = "wrong-passphrase";
        // SAFETY: `snap_ptr` and `wrong` are readable for their respective lengths.
        assert!(unsafe {
            traject_edge_from_snapshot_with_passphrase(
                snap_ptr,
                out_len,
                wrong.as_ptr() as *const c_char,
                wrong.len(),
            )
        }
        .is_null());
        assert!(
            // SAFETY: `snap_ptr` is readable for `out_len` bytes; NULL passphrase is rejected before read.
            unsafe { traject_edge_from_snapshot_with_passphrase(snap_ptr, out_len, ptr::null(), 0) }
                .is_null()
        );
        // SAFETY: `snap_ptr` and `pass_ptr` are readable for their respective lengths.
        let h2 = unsafe {
            traject_edge_from_snapshot_with_passphrase(snap_ptr, out_len, pass_ptr, pass.len())
        };
        assert!(!h2.is_null());
        // SAFETY: `h2` is a live handle.
        assert_eq!(unsafe { traject_edge_is_encrypted(h2) }, 1);
        // SAFETY: `h2` is a live handle.
        assert_eq!(unsafe { traject_edge_format_level(h2) }, 2);
        let rec = call_op(
            h2,
            r#"{"op":"recall_memory","user_id":"alice","query":"CABI_LEVEL2_CANARY","top_k":3}"#,
        );
        assert_eq!(rec.get("hits").unwrap().as_array().unwrap().len(), 1);

        let h1 = traject_edge_open();
        assert!(!h1.is_null());
        let salt = b"cabi-salt-16byte";
        assert_eq!(
            // SAFETY: `h1` is live and `pass_ptr`/`salt` are readable for their respective lengths.
            unsafe {
                traject_edge_set_encryption_passphrase(
                    h1,
                    pass_ptr,
                    pass.len(),
                    salt.as_ptr(),
                    salt.len(),
                )
            },
            0
        );
        let mut level1_len: usize = 0;
        // SAFETY: `h1` is live and `&mut level1_len` is a valid writable `usize`.
        let level1_ptr = unsafe { traject_edge_save_bytes(h1, &mut level1_len) };
        assert!(!level1_ptr.is_null());
        // SAFETY: `level1_ptr` and `pass_ptr` are readable for their respective lengths.
        assert!(unsafe {
            traject_edge_from_snapshot_with_passphrase(level1_ptr, level1_len, pass_ptr, pass.len())
        }
        .is_null());

        // SAFETY: All pointers and handles were allocated by C-ABI functions above and freed once.
        unsafe {
            traject_edge_free_bytes(snap_ptr, out_len);
            traject_edge_free_bytes(level1_ptr, level1_len);
            traject_edge_close(h);
            traject_edge_close(h1);
            traject_edge_close(h2);
        }
    }

    #[test]
    fn test_c_abi_compaction_and_flight_recorder_exports() {
        let seed = [0x5Au8; 32];
        // SAFETY: `seed` is readable for 32 bytes.
        assert_eq!(unsafe { traject_edge_seed_entropy(seed.as_ptr(), seed.len()) }, 0);

        let h = traject_edge_open();
        assert!(!h.is_null());

        // Helper to invoke out_ptr/out_len C-ABI calls safely
        let read_out_json = |ptr: *mut u8, len: usize| -> JsonValue {
            assert!(!ptr.is_null() && len > 0);
            // SAFETY: `ptr` is a non-null FFI response buffer readable for `len` bytes.
            let s = unsafe {
                std::str::from_utf8(std::slice::from_raw_parts(ptr, len))
                    .unwrap()
                    .to_string()
            };
            // SAFETY: `ptr` was allocated by the C-ABI export with `len` bytes and freed once.
            unsafe { traject_edge_free_bytes(ptr, len) };
            json::parse(&s).unwrap()
        };

        // 1. Record compaction turns + compaction edge
        let mut out_ptr: *mut u8 = ptr::null_mut();
        let mut out_len: usize = 0;
        let t0_req = r#"{"trace_id":"cabi-tr","role":"system","content":"NEVER modify Cargo.toml."}"#;
        assert_eq!(
            // SAFETY: `h` is live, `t0_req` is readable, and `out_ptr`/`out_len` are writable non-overlapping slots.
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
            // SAFETY: `h` is live, `t1_req` is readable, and `out_ptr`/`out_len` are writable non-overlapping slots.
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
            // SAFETY: `h` is live, `s1_req` is readable, and `out_ptr`/`out_len` are writable non-overlapping slots.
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
            // SAFETY: `h` is live, `edge_req` is readable, and `out_ptr`/`out_len` are writable non-overlapping slots.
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
            // SAFETY: `h` is live, `tid`/`mode` are readable, and `out_ptr`/`out_len` are writable non-overlapping slots.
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
            // SAFETY: `h` is live, `tid` is readable, and `out_ptr`/`out_len` are writable non-overlapping slots.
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
            // SAFETY: `h` is live and `key_hex` is readable for 64 bytes.
            unsafe {
                traject_edge_set_encryption_key_hex(
                    h,
                    key_hex.as_ptr() as *const c_char,
                    key_hex.len(),
                )
            },
            0
        );
        let policy = r#"{"policy_id":"cabi-veh","version":1,"fleet_id":"fleet-cabi","vehicle_or_node_id":"vin-1","max_ring_bytes":65536,"max_ring_duration_ms":10000,"rules":[{"rule_id":"p0_steer","priority":0,"pre_trigger_ms":1000,"post_trigger_ms":500,"cooldown_ms":100,"max_clips_per_hour":60,"condition":{"type":"human_steering_override","min_torque_nm":4.0}}]}"#;
        assert_eq!(
            // SAFETY: `h` is live and `policy` is readable for `policy.len()` bytes.
            unsafe {
                tdb_edge_flight_deploy_policy_json(
                    h,
                    policy.as_ptr() as *const c_char,
                    policy.len(),
                )
            },
            0
        );

        let f1 = r#"{"timestamp_ms":1000,"modality":"camera:0","payload_text":"CABI_VEH_CANARY_9911","metrics":{"ego_speed_mps":20.0}}"#;
        let f2 = r#"{"timestamp_ms":1500,"modality":"can_bus","payload_text":"steer_override","metrics":{"steering_override":6.5}}"#;
        let f3 = r#"{"timestamp_ms":2500,"modality":"camera:0","payload_text":"post_trigger_frame"}"#;
        for (idx, frame) in [f1, f2, f3].iter().enumerate() {
            assert_eq!(
                // SAFETY: `h` is live, `frame` is readable, and `out_ptr`/`out_len` are writable non-overlapping slots.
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
            // SAFETY: `h` is live and `out_ptr`/`out_len` are writable non-overlapping slots.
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
                .windows(b"CABI_VEH_CANARY_9911".len())
                .any(|w| w == b"CABI_VEH_CANARY_9911")
        );

        let clip_id = clip0.get("clip_id").unwrap().as_str().unwrap();
        assert_eq!(
            // SAFETY: `h` is live and `clip_id` is readable for `clip_id.len()` bytes.
            unsafe {
                tdb_edge_flight_ack_clip(h, clip_id.as_ptr() as *const c_char, clip_id.len())
            },
            1
        );
        // Second ack is idempotent -> returns 0
        assert_eq!(
            // SAFETY: `h` is live and `clip_id` is readable for `clip_id.len()` bytes.
            unsafe {
                tdb_edge_flight_ack_clip(h, clip_id.as_ptr() as *const c_char, clip_id.len())
            },
            0
        );

        // Null handle safety checks
        assert_eq!(
            // SAFETY: NULL handle is checked and rejected; `out_ptr`/`out_len` are valid writable slots.
            unsafe { tdb_edge_flight_drain_clips_json(ptr::null_mut(), 1024, &mut out_ptr, &mut out_len) },
            -1
        );
        assert_eq!(
            // SAFETY: `h` is live and `b"bad"` is readable for 3 bytes (rejected for length != 64).
            unsafe { tdb_edge_flight_ack_clip(h, b"bad".as_ptr() as *const c_char, 3) },
            -1
        );

        // SAFETY: `h` is a live handle closed once.
        unsafe { traject_edge_close(h) };
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn test_jni_exports_mock_env_safety_and_roundtrip() {
        use std::ffi::c_void;
        use std::sync::atomic::{AtomicIsize, Ordering};

        // Mock JVM object representations & balanced-release leak counters (UTF-16 JNI slots 163..=166)
        struct MockJString {
            units: Vec<u16>,
        }
        struct MockJByteArray {
            bytes: Vec<u8>,
        }

        static STR_BORROWS: AtomicIsize = AtomicIsize::new(0);
        static ARR_BORROWS: AtomicIsize = AtomicIsize::new(0);

        unsafe extern "system" fn mock_new_string(
            _env: JNIEnv,
            chars: *const JChar,
            len: JSize,
        ) -> JString {
            if len < 0 || (len > 0 && chars.is_null()) {
                return ptr::null_mut();
            }
            let units = if len == 0 {
                Vec::new()
            } else {
                // SAFETY: Mock JNI caller guarantees `chars` is readable for `len` UTF-16 code units.
                unsafe { std::slice::from_raw_parts(chars, len as usize).to_vec() }
            };
            Box::into_raw(Box::new(MockJString { units })) as JString
        }

        unsafe extern "system" fn mock_get_string_length(_env: JNIEnv, jstr: JString) -> JSize {
            if jstr.is_null() {
                return 0;
            }
            // SAFETY: Mock JNI string pointers are live `Box<MockJString>` allocations created by this test.
            let s = unsafe { &*(jstr as *const MockJString) };
            s.units.len() as JSize
        }

        unsafe extern "system" fn mock_get_string_chars(
            _env: JNIEnv,
            jstr: JString,
            is_copy: *mut JBoolean,
        ) -> *const JChar {
            if jstr.is_null() {
                return ptr::null();
            }
            if !is_copy.is_null() {
                // SAFETY: Non-null `is_copy` is a writable `JBoolean` out-parameter.
                unsafe { *is_copy = 0 };
            }
            STR_BORROWS.fetch_add(1, Ordering::SeqCst);
            // SAFETY: Mock JNI string pointers are live `Box<MockJString>` allocations created by this test.
            let s = unsafe { &*(jstr as *const MockJString) };
            s.units.as_ptr()
        }

        unsafe extern "system" fn mock_release_string_chars(
            _env: JNIEnv,
            _jstr: JString,
            _chars: *const JChar,
        ) {
            STR_BORROWS.fetch_sub(1, Ordering::SeqCst);
        }

        unsafe extern "system" fn mock_get_array_length(_env: JNIEnv, arr: JArray) -> JSize {
            if arr.is_null() {
                return 0;
            }
            // SAFETY: Mock JNI byte arrays are live `Box<MockJByteArray>` allocations created by this test.
            let a = unsafe { &*(arr as *const MockJByteArray) };
            a.bytes.len() as JSize
        }

        unsafe extern "system" fn mock_new_byte_array(_env: JNIEnv, len: JSize) -> JByteArray {
            if len < 0 {
                return ptr::null_mut();
            }
            Box::into_raw(Box::new(MockJByteArray {
                bytes: vec![0u8; len as usize],
            })) as JByteArray
        }

        unsafe extern "system" fn mock_get_byte_array_elements(
            _env: JNIEnv,
            arr: JByteArray,
            is_copy: *mut JBoolean,
        ) -> *mut JByte {
            if arr.is_null() {
                return ptr::null_mut();
            }
            if !is_copy.is_null() {
                // SAFETY: Non-null `is_copy` is a writable `JBoolean` out-parameter.
                unsafe { *is_copy = 0 };
            }
            ARR_BORROWS.fetch_add(1, Ordering::SeqCst);
            // SAFETY: Mock JNI byte arrays are exclusively accessed single-threaded in this test.
            let a = unsafe { &mut *(arr as *mut MockJByteArray) };
            a.bytes.as_mut_ptr() as *mut JByte
        }

        unsafe extern "system" fn mock_release_byte_array_elements(
            _env: JNIEnv,
            _arr: JByteArray,
            _elems: *mut JByte,
            _mode: JInt,
        ) {
            ARR_BORROWS.fetch_sub(1, Ordering::SeqCst);
        }

        unsafe extern "system" fn mock_set_byte_array_region(
            _env: JNIEnv,
            arr: JByteArray,
            start: JSize,
            len: JSize,
            buf: *const JByte,
        ) {
            // SAFETY: `arr` is a live `MockJByteArray` allocated by `mock_new_byte_array`.
            let a = unsafe { &mut *(arr as *mut MockJByteArray) };
            // SAFETY: `buf` is readable for `len` bytes per JNI `SetByteArrayRegion`.
            let src = unsafe { std::slice::from_raw_parts(buf as *const u8, len as usize) };
            let st = start as usize;
            a.bytes[st..st + len as usize].copy_from_slice(src);
        }

        let make_str = |s: &str| -> JString {
            let units: Vec<u16> = s.encode_utf16().collect();
            Box::into_raw(Box::new(MockJString { units })) as JString
        };
        let make_raw_utf16 = |units: &[u16]| -> JString {
            Box::into_raw(Box::new(MockJString {
                units: units.to_vec(),
            })) as JString
        };
        let take_str = |js: JString| -> String {
            assert!(!js.is_null());
            // SAFETY: `js` was created by `Box::into_raw(Box::new(MockJString))` and taken once.
            let boxed = unsafe { Box::from_raw(js as *mut MockJString) };
            String::from_utf16(&boxed.units).unwrap()
        };
        let drop_str = |js: JString| {
            if !js.is_null() {
                // SAFETY: `js` was created by `Box::into_raw(Box::new(MockJString))` and dropped once.
                let _ = unsafe { Box::from_raw(js as *mut MockJString) };
            }
        };
        let make_bytes = |b: &[u8]| -> JByteArray {
            Box::into_raw(Box::new(MockJByteArray { bytes: b.to_vec() })) as JByteArray
        };
        let take_bytes = |ja: JByteArray| -> Vec<u8> {
            assert!(!ja.is_null());
            // SAFETY: `ja` was created by `Box::into_raw(Box::new(MockJByteArray))` and taken once.
            let boxed = unsafe { Box::from_raw(ja as *mut MockJByteArray) };
            boxed.bytes
        };
        let drop_bytes = |ja: JByteArray| {
            if !ja.is_null() {
                // SAFETY: `ja` was created by `Box::into_raw(Box::new(MockJByteArray))` and dropped once.
                let _ = unsafe { Box::from_raw(ja as *mut MockJByteArray) };
            }
        };

        let mut vt = JniNativeInterface::zeroed();
        vt.new_string = Some(mock_new_string);
        vt.get_string_length = Some(mock_get_string_length);
        vt.get_string_chars = Some(mock_get_string_chars);
        vt.release_string_chars = Some(mock_release_string_chars);
        vt.get_array_length = Some(mock_get_array_length);
        vt.new_byte_array = Some(mock_new_byte_array);
        vt.get_byte_array_elements = Some(mock_get_byte_array_elements);
        vt.release_byte_array_elements = Some(mock_release_byte_array_elements);
        vt.set_byte_array_region = Some(mock_set_byte_array_region);

        let mut env_ptr: *const JniNativeInterface = &vt;
        let env: JNIEnv = &mut env_ptr;
        let cls: JClass = ptr::null_mut::<c_void>();

        // 1. Version + null JNIEnv safety
        // SAFETY: `env` points to a valid initialized mock `JniNativeInterface`.
        let ver_js = unsafe { Java_ai_futureagi_trajectdb_TrajectEdge_nativeVersion(env, cls) };
        let ver = take_str(ver_js);
        assert!(ver.ends_with("-edge"));
        // SAFETY: NULL `JNIEnv` is handled safely and returns NULL.
        assert!(unsafe {
            Java_ai_futureagi_trajectdb_TrajectEdge_nativeVersion(ptr::null_mut(), cls)
        }
        .is_null());

        // 2. Open, encrypt with 32B raw key, ingest secret canary, snapshot roundtrip
        // SAFETY: `env` points to a valid mock `JNIEnv`.
        let h = unsafe { Java_ai_futureagi_trajectdb_TrajectEdge_nativeOpen(env, cls) };
        assert!(h > 0);
        assert_eq!(
            // SAFETY: `env` is valid and `h` is an active JNI handle ID.
            unsafe { Java_ai_futureagi_trajectdb_TrajectEdge_nativeIsEncrypted(env, cls, h) },
            0
        );

        let key32 = [0x3Cu8; 32];
        let key_arr = make_bytes(&key32);
        assert_eq!(
            // SAFETY: `env` is valid, `h` is active, and `key_arr` is a live mock `JByteArray`.
            unsafe {
                Java_ai_futureagi_trajectdb_TrajectEdge_nativeSetEncryptionKey(
                    env, cls, h, key_arr,
                )
            },
            0
        );
        assert_eq!(
            // SAFETY: `env` is valid and `h` is active.
            unsafe { Java_ai_futureagi_trajectdb_TrajectEdge_nativeIsEncrypted(env, cls, h) },
            1
        );

        let op_js = make_str(
            r#"{"op":"remember","id":"jni-m1","user_id":"android","content":"JNI_SECRET_CANARY_42","valid_from_ms":1000,"importance":0.95}"#,
        );
        // SAFETY: `env` is valid, `h` is active, and `op_js` is a live mock `JString`.
        let res_js =
            unsafe { Java_ai_futureagi_trajectdb_TrajectEdge_nativeExecJson(env, cls, h, op_js) };
        drop_str(op_js);
        assert!(take_str(res_js).contains("\"ok\":true"));

        // SAFETY: `env` is valid and `h` is active.
        let snap_arr =
            unsafe { Java_ai_futureagi_trajectdb_TrajectEdge_nativeSaveSnapshot(env, cls, h) };
        let snap = take_bytes(snap_arr);
        assert_eq!(&snap[0..4], b"TEDE");
        assert!(!snap
            .windows(b"JNI_SECRET_CANARY_42".len())
            .any(|w| w == b"JNI_SECRET_CANARY_42"));

        // Fail closed without key, succeed with key32
        let snap_in = make_bytes(&snap);
        assert_eq!(
            // SAFETY: `env` is valid, `snap_in` is a live mock `JByteArray`, and NULL key is allowed.
            unsafe {
                Java_ai_futureagi_trajectdb_TrajectEdge_nativeLoadSnapshot(
                    env,
                    cls,
                    snap_in,
                    ptr::null_mut(),
                )
            },
            0
        );
        // SAFETY: `env` is valid and `snap_in`/`key_arr` are live mock `JByteArray`s.
        let h2 = unsafe {
            Java_ai_futureagi_trajectdb_TrajectEdge_nativeLoadSnapshot(env, cls, snap_in, key_arr)
        };
        drop_bytes(snap_in);
        drop_bytes(key_arr);
        assert!(h2 > 0);

        // 3. Invalid handles, null pointers, and unpaired UTF-16 surrogates fail closed safely
        let bad_utf16 = make_raw_utf16(&[0xD800u16, 0x0041u16]);
        // SAFETY: `env` is valid, `h2` is active, and `bad_utf16` is a live mock `JString`.
        assert!(unsafe {
            Java_ai_futureagi_trajectdb_TrajectEdge_nativeExecJson(env, cls, h2, bad_utf16)
        }
        .is_null());
        drop_str(bad_utf16);
        // SAFETY: `env` is valid.
        let err_js = unsafe { Java_ai_futureagi_trajectdb_TrajectEdge_nativeLastError(env, cls) };
        assert!(take_str(err_js).to_lowercase().contains("utf-16"));

        // Forged handle 0x7FFF_DEAD_BEEF must NOT crash!
        let ping_js = make_str(r#"{"op":"stats"}"#);
        // SAFETY: `env` and `ping_js` are valid; forged handle IDs are rejected by table lookup.
        assert!(unsafe {
            Java_ai_futureagi_trajectdb_TrajectEdge_nativeExecJson(
                env,
                cls,
                0x7FFF_DEAD_BEEF_i64,
                ping_js,
            )
        }
        .is_null());
        // SAFETY: `env` is valid and NULL `op_json` is rejected cleanly.
        assert!(unsafe {
            Java_ai_futureagi_trajectdb_TrajectEdge_nativeExecJson(env, cls, h2, ptr::null_mut())
        }
        .is_null());
        assert_eq!(
            // SAFETY: `env` is valid and invalid handle `0` returns `-1`.
            unsafe { Java_ai_futureagi_trajectdb_TrajectEdge_nativeFlushWal(env, cls, 0) },
            -1
        );

        // Close + double-close + post-close use-after-free protection
        // SAFETY: `nativeClose` removes IDs from the handle table and is idempotent.
        unsafe {
            Java_ai_futureagi_trajectdb_TrajectEdge_nativeClose(env, cls, h);
            Java_ai_futureagi_trajectdb_TrajectEdge_nativeClose(env, cls, h);
            Java_ai_futureagi_trajectdb_TrajectEdge_nativeClose(env, cls, h2);
        }
        // SAFETY: `env` and `ping_js` are valid; closed handle ID `h2` is rejected by lookup.
        assert!(unsafe {
            Java_ai_futureagi_trajectdb_TrajectEdge_nativeExecJson(env, cls, h2, ping_js)
        }
        .is_null());
        drop_str(ping_js);

        // 100% balanced JNI release guarantees (zero pinned buffer leaks!)
        assert_eq!(STR_BORROWS.load(Ordering::SeqCst), 0);
        assert_eq!(ARR_BORROWS.load(Ordering::SeqCst), 0);
    }
}
