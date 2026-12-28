//! Panic-Safe Zero-Dependency C-ABI for Embedded TrajectDB ("SQLite / DuckDB for AI Agents").
//!
//! Exposes the full TrajectDB SQL/ATQL, Merkle-DAG, Eval LSM, FST full-text, and disk-paged
//! IVF-RaBitQ vector engine directly in-process via `libtrajectdb.{dylib,so,dll}` with zero
//! server processes, zero network hops, and zero additional crate dependencies.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::ffi::{CStr, CString};
use std::fs::{self, DirBuilder};
use std::os::raw::c_char;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::ptr;

use crate::codec::json::{self, JsonValue};
use crate::engine::{DEFAULT_TX_SESSION, DbConfig, TrajectDb, TxSessionStatus};
use crate::error::{DbError, Result};
use crate::model::ids::{SpanId, TraceId};
use crate::model::span::Span;
use crate::storage::bundle::{LockedBundle, pack_dir_to_tdb, unpack_tdb_to_dir};
use crate::storage::ivf_vector::{IvfBuildConfig, IvfVectorItem};
use crate::storage::vector::DistanceMetric;

static VERSION_CSTR: &[u8] = concat!(env!("CARGO_PKG_VERSION"), "\0").as_bytes();

/// Create an exclusive, private (`0700` on Unix) temporary directory for an embedded `:memory:`
/// handle using 128-bit OS CSPRNG randomness. Never uses `create_dir_all` and never adopts an
/// existing or pre-created directory or symlink.
fn create_exclusive_memory_dir(base_dir: &Path) -> Result<PathBuf> {
    const MAX_ATTEMPTS: usize = 64;
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut builder = DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    for _ in 0..MAX_ATTEMPTS {
        let mut rnd = [0u8; 16];
        getrandom::getrandom(&mut rnd).map_err(|e| {
            DbError::Storage(format!(
                "OS CSPRNG getrandom failed for :memory: temp dir: {e}"
            ))
        })?;
        let mut hex = String::with_capacity(32);
        for b in rnd {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        let candidate = base_dir.join(format!("trajectdb_mem_{hex}"));
        match builder.create(&candidate) {
            Ok(()) => {
                let meta = fs::symlink_metadata(&candidate)?;
                if !meta.file_type().is_dir() {
                    return Err(DbError::Storage(format!(
                        ":memory: work dir '{}' is not a real directory",
                        candidate.display()
                    )));
                }
                return Ok(candidate);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(DbError::Storage(format!(
        "failed to create exclusive :memory: work dir under '{}' after {MAX_ATTEMPTS} attempts",
        base_dir.display()
    )))
}

thread_local! {
    static LAST_ERROR: RefCell<Option<CString>> = const { RefCell::new(None) };
}

fn set_last_error(msg: impl AsRef<str>) {
    let clean = msg.as_ref().replace('\0', " ");
    let _ = LAST_ERROR.try_with(|slot| {
        if let Ok(mut guard) = slot.try_borrow_mut() {
            *guard = CString::new(clean).ok();
        }
    });
}

fn clear_last_error() {
    let _ = LAST_ERROR.try_with(|slot| {
        if let Ok(mut guard) = slot.try_borrow_mut() {
            *guard = None;
        }
    });
}

/// Convert a caller-provided NUL-terminated UTF-8 C string pointer into `&str`.
///
/// # Safety
/// If non-null, `ptr` must point to a valid NUL-terminated C string remaining readable for `'a`.
unsafe fn cstr_to_str<'a>(ptr: *const c_char, name: &str) -> Result<&'a str> {
    if ptr.is_null() {
        return Err(DbError::InvalidArgument(format!("{name} pointer is null")));
    }
    // SAFETY: Caller upholds that non-null `ptr` is a valid NUL-terminated C string for `'a`.
    unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .map_err(|e| DbError::InvalidArgument(format!("{name} is not valid UTF-8: {e}")))
}

fn string_to_c_ptr(s: String) -> *mut c_char {
    let sanitized = if s.contains('\0') {
        s.replace('\0', " ")
    } else {
        s
    };
    match CString::new(sanitized) {
        Ok(cs) => cs.into_raw(),
        Err(e) => {
            set_last_error(format!("CString allocation failed: {e}"));
            ptr::null_mut()
        }
    }
}

enum HandleMode {
    Directory,
    Memory {
        work_dir: PathBuf,
    },
    SingleFile {
        work_dir: PathBuf,
        bundle: LockedBundle,
    },
}

/// Opaque embedded handle owned across the C-ABI boundary.
pub struct TrajectDbHandle {
    db: Option<TrajectDb>,
    mode: HandleMode,
    save_lock: std::sync::Mutex<()>,
    /// Every engine call holds this for read. A save of a `.tdb` handle holds it for write, so
    /// that no workspace file changes while it is packed. Taken after `save_lock`.
    pack_gate: std::sync::RwLock<()>,
    closed: bool,
}

impl TrajectDbHandle {
    fn open_embedded(path_str: &str) -> Result<Self> {
        let trimmed = path_str.trim();
        if trimmed.is_empty() {
            return Err(DbError::InvalidArgument("path must not be empty".into()));
        }
        if trimmed == ":memory:" {
            let work_dir = create_exclusive_memory_dir(&std::env::temp_dir())?;
            let mut cfg = DbConfig::new(&work_dir);
            cfg.wal_sync_mode = crate::storage::wal::SyncMode::Buffered;
            let db = match TrajectDb::open(cfg) {
                Ok(db) => db,
                Err(e) => {
                    let _ = fs::remove_dir_all(&work_dir);
                    return Err(e);
                }
            };
            return Ok(Self {
                db: Some(db),
                mode: HandleMode::Memory { work_dir },
                save_lock: std::sync::Mutex::new(()),
                pack_gate: std::sync::RwLock::new(()),
                closed: false,
            });
        }

        let p = Path::new(trimmed);
        if p.extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("tdb"))
        {
            let bundle = LockedBundle::acquire(p, None)?;
            let work_dir = bundle.prepare_workspace()?;
            let mut cfg = DbConfig::new(&work_dir);
            cfg.single_server = true;
            let db = match TrajectDb::open(cfg) {
                Ok(db) => db,
                Err(e) => {
                    let _ = bundle.retire_workspace(&work_dir);
                    return Err(e);
                }
            };
            return Ok(Self {
                db: Some(db),
                mode: HandleMode::SingleFile {
                    work_dir,
                    bundle,
                },
                save_lock: std::sync::Mutex::new(()),
                pack_gate: std::sync::RwLock::new(()),
                closed: false,
            });
        }

        let mut cfg = DbConfig::new(p);
        cfg.single_server = true;
        let db = TrajectDb::open(cfg)?;
        Ok(Self {
            db: Some(db),
            mode: HandleMode::Directory,
            save_lock: std::sync::Mutex::new(()),
            pack_gate: std::sync::RwLock::new(()),
            closed: false,
        })
    }

    fn db_ref(&self) -> Result<&TrajectDb> {
        self.db
            .as_ref()
            .ok_or_else(|| DbError::InvalidArgument("TrajectDbHandle already closed".into()))
    }

    /// The engine together with a read guard that holds off the pack of a `.tdb` save. Bind the
    /// guard for the whole engine call, and take it only once per call: a second read on the same
    /// thread can wait forever behind a waiting save.
    fn gated_db(&self) -> Result<(std::sync::RwLockReadGuard<'_, ()>, &TrajectDb)> {
        let gate = self.pack_gate.read().unwrap_or_else(|e| e.into_inner());
        Ok((gate, self.db_ref()?))
    }

    fn save(&self) -> Result<()> {
        let _guard = self.save_lock.lock().unwrap_or_else(|e| e.into_inner());
        let db = self.db_ref()?;
        // Only a `.tdb` handle packs its workspace; other saves neither wait for running calls
        // nor hold back new ones.
        let _gate = matches!(self.mode, HandleMode::SingleFile { .. })
            .then(|| self.pack_gate.write().unwrap_or_else(|e| e.into_inner()));
        db.flush()?;
        db.custom_tables().flush_all()?;
        if let HandleMode::SingleFile { bundle, work_dir } = &self.mode {
            bundle.pack(work_dir)?;
        }
        Ok(())
    }

    fn close_and_cleanup(&mut self) -> Result<()> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        let mut save_res = Ok(());
        if let Some(db) = self.db.take() {
            if let Err(e) = db.flush() {
                save_res = Err(e);
            } else if let Err(e) = db.custom_tables().flush_all() {
                save_res = Err(e);
            }
            drop(db);
        }
        match &mut self.mode {
            HandleMode::Directory => {}
            HandleMode::Memory { work_dir } => {
                let _ = fs::remove_dir_all(work_dir);
            }
            HandleMode::SingleFile { bundle, work_dir } => {
                if save_res.is_ok() {
                    if let Err(e) = bundle.pack(work_dir) {
                        // Preserve `work_dir` on save failure so unsaved data is NEVER lost!
                        save_res = Err(e);
                    } else {
                        bundle.retire_workspace(work_dir)?;
                    }
                }
                save_res = save_res.map_err(|e| {
                    DbError::Storage(format!("{e}. Unsaved data retained at {}", work_dir.display()))
                });
            }
        }
        save_res
    }
}

impl Drop for TrajectDbHandle {
    fn drop(&mut self) {
        let _ = self.close_and_cleanup();
    }
}

/// Static TrajectDB version string (do NOT free).
#[unsafe(no_mangle)]
pub extern "C" fn trajectdb_version() -> *const c_char {
    VERSION_CSTR.as_ptr() as *const c_char
}

/// Thread-local last error string (NULL if last call succeeded; do NOT free).
#[unsafe(no_mangle)]
pub extern "C" fn trajectdb_last_error() -> *const c_char {
    LAST_ERROR
        .try_with(|slot| match slot.try_borrow().ok().and_then(|g| g.as_ref().map(|c| c.as_ptr())) {
            Some(p) => p,
            None => ptr::null(),
        })
        .unwrap_or(ptr::null())
}

/// Free a UTF-8 C string previously allocated by a `trajectdb_*_json` function.
///
/// # Safety
/// `ptr` must be NULL or a pointer previously returned by `trajectdb_*_json` and not yet freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn trajectdb_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: `ptr` came from `CString::into_raw()`.
            unsafe {
                drop(CString::from_raw(ptr));
            }
        }));
    }
}

/// Open an embedded TrajectDB instance (`":memory:"`, `"*.tdb"` single file, or directory).
///
/// # Safety
/// `path` must be a valid NUL-terminated UTF-8 C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn trajectdb_open(path: *const c_char) -> *mut TrajectDbHandle {
    clear_last_error();
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<*mut TrajectDbHandle> {
        // SAFETY: Caller guarantees `path` is NULL or a valid NUL-terminated C string for this call.
        let p = unsafe { cstr_to_str(path, "path")? };
        let handle = TrajectDbHandle::open_embedded(p)?;
        Ok(Box::into_raw(Box::new(handle)))
    }));
    match res {
        Ok(Ok(ptr)) => ptr,
        Ok(Err(e)) => {
            set_last_error(e.to_string());
            ptr::null_mut()
        }
        Err(_) => {
            set_last_error("panic inside trajectdb_open");
            ptr::null_mut()
        }
    }
}

/// Flush pending writes and (for `.tdb` handles) atomically persist the `.tdb` bundle.
///
/// # Safety
/// `handle` must be a valid pointer returned by `trajectdb_open`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn trajectdb_save(handle: *mut TrajectDbHandle) -> i32 {
    clear_last_error();
    if handle.is_null() {
        set_last_error("handle is null");
        return -1;
    }
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<()> {
        // SAFETY: Caller guarantees `handle` is live.
        let h = unsafe { &*handle };
        h.save()
    }));
    match res {
        Ok(Ok(())) => 0,
        Ok(Err(e)) => {
            set_last_error(e.to_string());
            -1
        }
        Err(_) => {
            set_last_error("panic inside trajectdb_save");
            -1
        }
    }
}

/// Flush, atomically save `.tdb` (if single-file), and destroy `handle`.
///
/// # Safety
/// `handle` must be NULL or a valid pointer from `trajectdb_open` not previously closed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn trajectdb_close(handle: *mut TrajectDbHandle) -> i32 {
    clear_last_error();
    if handle.is_null() {
        return 0;
    }
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<()> {
        // SAFETY: Takes exclusive ownership of the boxed handle.
        let mut boxed = unsafe { Box::from_raw(handle) };
        boxed.close_and_cleanup()
    }));
    match res {
        Ok(Ok(())) => 0,
        Ok(Err(e)) => {
            set_last_error(e.to_string());
            -1
        }
        Err(_) => {
            set_last_error("panic inside trajectdb_close");
            -1
        }
    }
}

/// Execute SQL/ATQL in-process and return canonical JSON result.
///
/// # Safety
/// `handle` must be live and `sql` must be a valid NUL-terminated UTF-8 C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn trajectdb_query_json(
    handle: *mut TrajectDbHandle,
    sql: *const c_char,
) -> *mut c_char {
    clear_last_error();
    if handle.is_null() {
        set_last_error("handle is null");
        return ptr::null_mut();
    }
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<String> {
        // SAFETY: Caller guarantees non-null `handle` is live for the duration of this call.
        let h = unsafe { &*handle };
        // SAFETY: Caller guarantees `sql` is NULL or a valid NUL-terminated C string for this call.
        let sql_str = unsafe { cstr_to_str(sql, "sql")? };
        let (_gate, db) = h.gated_db()?;
        let qr = db.query(sql_str)?;
        Ok(qr.to_json().to_canonical_string())
    }));
    match res {
        Ok(Ok(s)) => string_to_c_ptr(s),
        Ok(Err(e)) => {
            set_last_error(e.to_string());
            ptr::null_mut()
        }
        Err(_) => {
            set_last_error("panic inside trajectdb_query_json");
            ptr::null_mut()
        }
    }
}

/// Ingest a JSON span object OR a JSON array of span objects in-process.
///
/// # Safety
/// `handle` must be live and `spans_json` must be a valid NUL-terminated UTF-8 C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn trajectdb_ingest_spans_json(
    handle: *mut TrajectDbHandle,
    spans_json: *const c_char,
) -> *mut c_char {
    clear_last_error();
    if handle.is_null() {
        set_last_error("handle is null");
        return ptr::null_mut();
    }
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<String> {
        // SAFETY: Caller guarantees non-null `handle` is live for the duration of this call.
        let h = unsafe { &*handle };
        // SAFETY: Caller guarantees `spans_json` is NULL or a valid NUL-terminated C string.
        let raw = unsafe { cstr_to_str(spans_json, "spans_json")? };
        let parsed = json::parse(raw)?;
        let mut spans = Vec::new();
        match parsed {
            JsonValue::Array(arr) => {
                spans.reserve(arr.len());
                for item in arr {
                    spans.push(Span::from_json(&item)?);
                }
            }
            JsonValue::Object(ref obj) if obj.contains_key("spans") => {
                let arr = obj
                    .get("spans")
                    .and_then(|v| v.as_array())
                    .ok_or_else(|| DbError::InvalidArgument("'spans' field must be an array".into()))?;
                spans.reserve(arr.len());
                for item in arr {
                    spans.push(Span::from_json(item)?);
                }
            }
            other => {
                spans.push(Span::from_json(&other)?);
            }
        }
        let count = spans.len();
        let (_gate, db) = h.gated_db()?;
        // SQL calls share the default transaction session, but this path stores spans directly,
        // so a later ROLLBACK could not remove them.
        if db.tx_session_status_in(DEFAULT_TX_SESSION)? == TxSessionStatus::Active {
            return Err(DbError::InvalidArgument(
                "SQLSTATE 0A000: feature not supported — trajectdb_ingest_spans_json is \
                 non-transactional and refused inside an active transaction; use SQL INSERT INTO \
                 spans, or COMMIT or ROLLBACK first"
                    .into(),
            ));
        }
        db.ingest_spans(spans)?;
        let mut out = BTreeMap::new();
        out.insert("ingested".into(), JsonValue::Int(count as i64));
        Ok(JsonValue::Object(out).to_canonical_string())
    }));
    match res {
        Ok(Ok(s)) => string_to_c_ptr(s),
        Ok(Err(e)) => {
            set_last_error(e.to_string());
            ptr::null_mut()
        }
        Err(_) => {
            set_last_error("panic inside trajectdb_ingest_spans_json");
            ptr::null_mut()
        }
    }
}

/// Build a disk-paged `.tivf` IVF-RaBitQ vector index in-process.
///
/// # Safety
/// `handle` must be live and `req_json` must be a valid NUL-terminated UTF-8 C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn trajectdb_build_ivf_json(
    handle: *mut TrajectDbHandle,
    req_json: *const c_char,
) -> *mut c_char {
    clear_last_error();
    if handle.is_null() {
        set_last_error("handle is null");
        return ptr::null_mut();
    }
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<String> {
        // SAFETY: Caller guarantees non-null `handle` is live for the duration of this call.
        let h = unsafe { &*handle };
        // SAFETY: Caller guarantees `req_json` is NULL or a valid NUL-terminated C string.
        let raw = unsafe { cstr_to_str(req_json, "req_json")? };
        let val = json::parse(raw)?;
        let obj = val
            .as_object()
            .ok_or_else(|| DbError::InvalidArgument("build_ivf request must be JSON object".into()))?;
        let items_arr = obj
            .get("items")
            .and_then(|v| v.as_array())
            .ok_or_else(|| DbError::InvalidArgument("build_ivf requires 'items' array".into()))?;
        let mut items = Vec::with_capacity(items_arr.len());
        let mut inferred_dim = 0usize;
        let mut raw_ids: Vec<(Option<String>, Option<String>)> =
            Vec::with_capacity(items_arr.len());
        let mut has_any_raw_id = false;
        for it in items_arr {
            let m = it
                .as_object()
                .ok_or_else(|| DbError::InvalidArgument("each IVF item must be JSON object".into()))?;
            let (tid, raw_tid) = match m.get("trace_id").and_then(|v| v.as_str()).map(str::trim) {
                Some(s) => TraceId::parse_lossless(s),
                None => (TraceId::new_random(), None),
            };
            let (sid, raw_sid) = match m.get("span_id").and_then(|v| v.as_str()).map(str::trim) {
                Some(s) => SpanId::parse_lossless(s),
                None => (SpanId::new_random(), None),
            };
            if raw_tid.is_some() || raw_sid.is_some() {
                has_any_raw_id = true;
            }
            raw_ids.push((raw_tid, raw_sid));
            let tenant_id = m
                .get("tenant_id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let vec_arr = m
                .get("vector")
                .and_then(|v| v.as_array())
                .ok_or_else(|| DbError::InvalidArgument("IVF item missing 'vector' array".into()))?;
            let mut vector = Vec::with_capacity(vec_arr.len());
            for x in vec_arr {
                let f = x
                    .as_f64()
                    .ok_or_else(|| DbError::InvalidArgument("vector element must be number".into()))?;
                vector.push(f as f32);
            }
            if inferred_dim == 0 {
                inferred_dim = vector.len();
            }
            items.push(IvfVectorItem {
                trace_id: tid,
                span_id: sid,
                tenant_id,
                vector,
            });
        }
        let dim = obj
            .get("dim")
            .and_then(|v| v.as_i64())
            .map(|d| d as usize)
            .unwrap_or(inferred_dim);
        let metric = match obj.get("metric") {
            None | Some(JsonValue::Null) => DistanceMetric::Cosine,
            Some(JsonValue::String(raw)) => {
                let name = raw.trim().to_ascii_lowercase();
                match name.as_str() {
                    "cosine" => DistanceMetric::Cosine,
                    "l2" | "euclidean" => DistanceMetric::L2,
                    "dot" | "ip" => DistanceMetric::Dot,
                    _ => {
                        return Err(DbError::InvalidArgument(format!(
                            "unknown IVF metric '{name}': use cosine, l2 (euclidean) or dot (ip)"
                        )));
                    }
                }
            }
            Some(_) => return Err(DbError::InvalidArgument("'metric' must be a string".into())),
        };
        let nlist = obj
            .get("nlist")
            .and_then(|v| v.as_i64())
            .map(|n| n.max(0) as usize)
            .unwrap_or(0);
        let store_exact_f32 = obj
            .get("store_exact_f32")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let cfg = IvfBuildConfig {
            dim,
            metric,
            nlist,
            store_exact_f32,
            ..IvfBuildConfig::default()
        };
        let raw_slice = has_any_raw_id.then_some(raw_ids.as_slice());
        let (_gate, db) = h.gated_db()?;
        let sum = db.build_ivf_vector_index_with_raw_ids(&items, raw_slice, &cfg)?;
        let mut out = BTreeMap::new();
        let metric_name = match sum.metric {
            DistanceMetric::Cosine => "cosine",
            DistanceMetric::L2 => "l2",
            DistanceMetric::Dot => "dot",
        };
        out.insert("dim".into(), JsonValue::Int(sum.dim as i64));
        out.insert("metric".into(), JsonValue::String(metric_name.into()));
        out.insert("total_vectors".into(), JsonValue::Int(sum.total_vectors as i64));
        out.insert("nlist".into(), JsonValue::Int(sum.nlist as i64));
        out.insert("ram_bytes".into(), JsonValue::Int(sum.ram_bytes as i64));
        out.insert("file_bytes".into(), JsonValue::Int(sum.file_bytes as i64));
        out.insert("raw_f32_bytes".into(), JsonValue::Int(sum.raw_f32_bytes as i64));
        out.insert(
            "rabitq_bytes_on_disk".into(),
            JsonValue::Int(sum.rabitq_bytes_on_disk as i64),
        );
        Ok(JsonValue::Object(out).to_canonical_string())
    }));
    match res {
        Ok(Ok(s)) => string_to_c_ptr(s),
        Ok(Err(e)) => {
            set_last_error(e.to_string());
            ptr::null_mut()
        }
        Err(_) => {
            set_last_error("panic inside trajectdb_build_ivf_json");
            ptr::null_mut()
        }
    }
}

/// Search the disk-paged `.tivf` (or HNSW fallback) vector index in-process. The response's
/// `index` (repeated as `index_used`) is `ivf` for the `.tivf` index, or `hnsw` when none is
/// attached and the in-memory HNSW index answered; `degraded_reason` is `rows_unreadable` when
/// candidate rows or multimodal records could not be read, cold/remote storage is not attached, or
/// the check ran out of time (replacements can then be missing, and hits can be shown whose row no
/// longer exists), or otherwise says why the answer did not come from an IVF index in good
/// condition. With `"require_index":"ivf"` the call
/// returns NULL with an error instead of an HNSW answer.
///
/// # Safety
/// `handle` must be live and `req_json` must be a valid NUL-terminated UTF-8 C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn trajectdb_vector_search_json(
    handle: *mut TrajectDbHandle,
    req_json: *const c_char,
) -> *mut c_char {
    clear_last_error();
    if handle.is_null() {
        set_last_error("handle is null");
        return ptr::null_mut();
    }
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<String> {
        // SAFETY: Caller guarantees non-null `handle` is live for the duration of this call.
        let h = unsafe { &*handle };
        // SAFETY: Caller guarantees `req_json` is NULL or a valid NUL-terminated C string.
        let raw = unsafe { cstr_to_str(req_json, "req_json")? };
        let val = json::parse(raw)?;
        let obj = val
            .as_object()
            .ok_or_else(|| DbError::InvalidArgument("vector_search request must be JSON object".into()))?;
        let vec_arr = obj
            .get("vector")
            .and_then(|v| v.as_array())
            .ok_or_else(|| DbError::InvalidArgument("vector_search requires 'vector' array".into()))?;
        let mut q = Vec::with_capacity(vec_arr.len());
        for x in vec_arr {
            let f = x
                .as_f64()
                .ok_or_else(|| DbError::InvalidArgument("vector element must be number".into()))?;
            let xf = f as f32;
            if !xf.is_finite() {
                return Err(DbError::InvalidArgument(
                    "vector element must be finite".into(),
                ));
            }
            q.push(xf);
        }
        let k = match obj.get("k") {
            None | Some(JsonValue::Null) => 10usize,
            Some(JsonValue::Int(i)) if (1..=10_000).contains(i) => *i as usize,
            Some(_) => {
                return Err(DbError::InvalidArgument(
                    "'k' must be an integer in 1..=10000".into(),
                ));
            }
        };
        let nprobe = match obj.get("nprobe") {
            None | Some(JsonValue::Null) => 0usize,
            Some(JsonValue::Int(i)) if *i >= 0 => (*i as u64).min(65_536) as usize,
            Some(_) => {
                return Err(DbError::InvalidArgument(
                    "'nprobe' must be a non-negative integer".into(),
                ));
            }
        };
        let tenant_id = obj.get("tenant_id").and_then(|v| v.as_str());
        // `"ivf"` refuses an answer from the HNSW fallback when no IVF index is attached.
        let require_ivf = match obj.get("require_index") {
            None | Some(JsonValue::Null) => false,
            Some(JsonValue::String(s)) if s.trim().eq_ignore_ascii_case("ivf") => true,
            Some(_) => {
                return Err(DbError::InvalidArgument(
                    "require_index must be \"ivf\" when present".into(),
                ));
            }
        };
        let (_gate, db) = h.gated_db()?;
        let Some(outcome) = db.search_vector_index(&q, k, nprobe, tenant_id, require_ivf)? else {
            let reason = db.ivf_unavailable_reason()?.unwrap_or("ivf_not_attached");
            return Err(DbError::NotFound(format!(
                "IVF vector index unavailable ({reason}); require_index is \"ivf\", so the search \
                 was not answered from HNSW"
            )));
        };
        let crate::engine::VectorSearchOutcome {
            hits,
            stats,
            index,
            degraded_reason,
        } = outcome;

        let hits_json: Vec<JsonValue> = hits
            .into_iter()
            .map(|hit| {
                let mut m = BTreeMap::new();
                m.insert("trace_id".into(), JsonValue::String(hit.display_trace_id()));
                m.insert("span_id".into(), JsonValue::String(hit.display_span_id()));
                m.insert("distance".into(), JsonValue::Float(hit.distance as f64));
                m.insert("similarity".into(), JsonValue::Float(hit.similarity as f64));
                JsonValue::Object(m)
            })
            .collect();
        let mut st = BTreeMap::new();
        st.insert(
            "clusters_probed".into(),
            JsonValue::Int(stats.clusters_probed as i64),
        );
        st.insert(
            "candidates_scanned".into(),
            JsonValue::Int(stats.candidates_scanned as i64),
        );
        st.insert(
            "tenant_filtered_out".into(),
            JsonValue::Int(stats.tenant_filtered_out as i64),
        );
        st.insert(
            "bytes_fetched".into(),
            JsonValue::Int(stats.bytes_fetched as i64),
        );
        st.insert("used_exact_rerank".into(), JsonValue::Bool(stats.used_exact_rerank));

        let mut out = BTreeMap::new();
        out.insert("hits".into(), JsonValue::Array(hits_json));
        out.insert("stats".into(), JsonValue::Object(st));
        out.insert("index".into(), JsonValue::String(index.as_str().into()));
        // `index_used` repeats `index` for callers written against the earlier field name.
        out.insert("index_used".into(), JsonValue::String(index.as_str().into()));
        out.insert(
            "degraded_reason".into(),
            degraded_reason.map_or(JsonValue::Null, |r| JsonValue::String(r.into())),
        );
        Ok(JsonValue::Object(out).to_canonical_string())
    }));
    match res {
        Ok(Ok(s)) => string_to_c_ptr(s),
        Ok(Err(e)) => {
            set_last_error(e.to_string());
            ptr::null_mut()
        }
        Err(_) => {
            set_last_error("panic inside trajectdb_vector_search_json");
            ptr::null_mut()
        }
    }
}

/// Return database statistics as JSON.
///
/// # Safety
/// `handle` must be a valid live pointer from `trajectdb_open`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn trajectdb_stats_json(handle: *mut TrajectDbHandle) -> *mut c_char {
    clear_last_error();
    if handle.is_null() {
        set_last_error("handle is null");
        return ptr::null_mut();
    }
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<String> {
        // SAFETY: Caller guarantees non-null `handle` is live for the duration of this call.
        let h = unsafe { &*handle };
        let (_gate, db) = h.gated_db()?;
        let stats = db.stats()?;
        Ok(stats.to_json().to_canonical_string())
    }));
    match res {
        Ok(Ok(s)) => string_to_c_ptr(s),
        Ok(Err(e)) => {
            set_last_error(e.to_string());
            ptr::null_mut()
        }
        Err(_) => {
            set_last_error("panic inside trajectdb_stats_json");
            ptr::null_mut()
        }
    }
}

/// Atomically pack a TrajectDB directory into a single `.tdb` file.
///
/// # Safety
/// Both arguments must be valid NUL-terminated UTF-8 C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn trajectdb_pack_tdb(
    src_dir: *const c_char,
    out_tdb: *const c_char,
) -> i32 {
    clear_last_error();
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<()> {
        // SAFETY: Caller guarantees `src_dir` and `out_tdb` are valid NUL-terminated C strings.
        let src = unsafe { cstr_to_str(src_dir, "src_dir")? };
        // SAFETY: Caller guarantees `out_tdb` is a valid NUL-terminated C string.
        let out = unsafe { cstr_to_str(out_tdb, "out_tdb")? };
        let _ = pack_dir_to_tdb(src, out)?;
        Ok(())
    }));
    match res {
        Ok(Ok(())) => 0,
        Ok(Err(e)) => {
            set_last_error(e.to_string());
            -1
        }
        Err(_) => {
            set_last_error("panic inside trajectdb_pack_tdb");
            -1
        }
    }
}

/// Verify BLAKE3 integrity and unpack a `.tdb` file into `dst_dir`.
///
/// # Safety
/// Both arguments must be valid NUL-terminated UTF-8 C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn trajectdb_unpack_tdb(
    tdb_path: *const c_char,
    dst_dir: *const c_char,
) -> i32 {
    clear_last_error();
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<()> {
        // SAFETY: Caller guarantees `tdb_path` is a valid NUL-terminated C string.
        let tdb = unsafe { cstr_to_str(tdb_path, "tdb_path")? };
        // SAFETY: Caller guarantees `dst_dir` is a valid NUL-terminated C string.
        let dst = unsafe { cstr_to_str(dst_dir, "dst_dir")? };
        let _ = unpack_tdb_to_dir(tdb, dst)?;
        Ok(())
    }));
    match res {
        Ok(Ok(())) => 0,
        Ok(Err(e)) => {
            set_last_error(e.to_string());
            -1
        }
        Err(_) => {
            set_last_error("panic inside trajectdb_unpack_tdb");
            -1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    fn take_string(ptr: *mut c_char) -> String {
        assert!(!ptr.is_null(), "call failed: {:?}", last_error_text());
        // SAFETY: `ptr` is a non-null NUL-terminated string returned by a `trajectdb_*_json` call.
        let s = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_string();
        // SAFETY: `ptr` was returned by a `trajectdb_*_json` call and is freed once.
        unsafe { trajectdb_free_string(ptr) };
        s
    }

    fn last_error_text() -> Option<String> {
        let e = trajectdb_last_error();
        // SAFETY: a non-null result is a NUL-terminated thread-local string.
        (!e.is_null()).then(|| unsafe { CStr::from_ptr(e) }.to_string_lossy().into_owned())
    }

    #[test]
    fn save_holds_off_an_ingest_that_starts_during_the_pack() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Mutex};
        use std::time::{Duration, Instant};

        let dir = std::env::temp_dir().join(format!(
            "tdb_ffi_save_gate_{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&dir).unwrap();
        let path = CString::new(dir.join("a.tdb").to_str().unwrap()).unwrap();
        // SAFETY: `path` is a valid NUL-terminated string.
        let h = unsafe { trajectdb_open(path.as_ptr()) };
        assert!(!h.is_null(), "{:?}", last_error_text());
        let span = |name: &str| {
            CString::new(format!(
                r#"{{"trace_id":"{}","name":"{name}"}}"#,
                TraceId::new_random().to_hex()
            ))
            .unwrap()
        };
        let first = span("first");
        // SAFETY: `h` is live and `first` is a valid C string.
        take_string(unsafe { trajectdb_ingest_spans_json(h, first.as_ptr()) });

        let done = Arc::new(AtomicBool::new(false));
        let worker = Arc::new(Mutex::new(None));
        let (hook_done, hook_worker) = (done.clone(), worker.clone());
        let second = span("second");
        let addr = h as usize;
        let _hook = crate::storage::bundle::on_before_pack_reads(move || {
            let flag = hook_done.clone();
            *hook_worker.lock().unwrap() = Some(std::thread::spawn(move || {
                // SAFETY: the handle stays open until this thread is joined.
                let reply = take_string(unsafe {
                    trajectdb_ingest_spans_json(addr as *mut TrajectDbHandle, second.as_ptr())
                });
                flag.store(true, Ordering::SeqCst);
                reply
            }));
            let deadline = Instant::now() + Duration::from_millis(500);
            while !hook_done.load(Ordering::SeqCst) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
            assert!(!hook_done.load(Ordering::SeqCst), "the ingest ran during the pack");
        });
        // SAFETY: `h` is live.
        let rc = unsafe { trajectdb_save(h) };
        let save_error = last_error_text();
        let worker = worker.lock().unwrap().take().expect("the hook ran");
        assert_eq!(worker.join().unwrap(), r#"{"ingested":1}"#);
        assert_eq!(rc, 0, "{save_error:?}");
        let sql = CString::new("SELECT COUNT(*) AS n FROM spans").unwrap();
        // SAFETY: `h` is live and `sql` is a valid C string.
        let reply = take_string(unsafe { trajectdb_query_json(h, sql.as_ptr()) });
        assert!(reply.contains(r#""rows":[{"n":2}]"#), "{reply}");
        // SAFETY: `h` is live and closed once.
        assert_eq!(unsafe { trajectdb_close(h) }, 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_ffi_build_ivf_empty_string_ids_produce_deterministic_zero() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_ffi_ivf_zero_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path_c = CString::new(dir.to_string_lossy().as_ref()).unwrap();
        // SAFETY: `path_c` is a valid NUL-terminated `CString` alive for the call.
        let handle = unsafe { trajectdb_open(path_c.as_ptr()) };
        assert!(!handle.is_null(), "trajectdb_open failed");

        let req = CString::new(
            r#"{"items":[{"trace_id":"","span_id":"   ","vector":[1.0,0.0,0.0,0.0]}],"nlist":1,"nprobe":1}"#,
        )
        .unwrap();
        // SAFETY: `handle` is live from `trajectdb_open` and `req` is a valid `CString`.
        let build_ptr = unsafe { trajectdb_build_ivf_json(handle, req.as_ptr()) };
        assert!(!build_ptr.is_null(), "trajectdb_build_ivf_json must succeed");
        // SAFETY: `build_ptr` was allocated by `trajectdb_build_ivf_json` and freed once.
        unsafe { trajectdb_free_string(build_ptr) };

        let search_req = CString::new(r#"{"vector":[1.0,0.0,0.0,0.0],"k":1}"#).unwrap();
        // SAFETY: `handle` is live and `search_req` is a valid `CString`.
        let search_ptr = unsafe { trajectdb_vector_search_json(handle, search_req.as_ptr()) };
        assert!(!search_ptr.is_null(), "trajectdb_vector_search_json must succeed");
        // SAFETY: `search_ptr` is a non-null NUL-terminated string from `trajectdb_vector_search_json`.
        let search_str = unsafe { std::ffi::CStr::from_ptr(search_ptr) }
            .to_str()
            .unwrap()
            .to_string();
        // SAFETY: `search_ptr` was allocated by `trajectdb_vector_search_json` and freed once.
        unsafe { trajectdb_free_string(search_ptr) };

        let parsed = json::parse(&search_str).unwrap();
        let hits = parsed.get("hits").and_then(|v| v.as_array()).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(
            hits[0].get("trace_id").and_then(|v| v.as_str()),
            Some(TraceId::ZERO.to_hex().as_str()),
            "empty string trace_id in FFI build_ivf must map deterministically to TraceId::ZERO"
        );
        assert_eq!(
            hits[0].get("span_id").and_then(|v| v.as_str()),
            Some(SpanId::ZERO.to_hex().as_str()),
            "whitespace span_id in FFI build_ivf must map deterministically to SpanId::ZERO"
        );

        // SAFETY: `handle` is a live pointer from `trajectdb_open` and closed exactly once.
        unsafe { trajectdb_close(handle) };
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn build_summary(req: &str) -> (String, *mut TrajectDbHandle, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "tdb_ffi_ivf_metric_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path_c = CString::new(dir.to_string_lossy().as_ref()).unwrap();
        // SAFETY: The path pointer is a live NUL-terminated CString for this call.
        let handle = unsafe { trajectdb_open(path_c.as_ptr()) };
        assert!(!handle.is_null(), "trajectdb_open failed");
        let req_c = CString::new(req).unwrap();
        // SAFETY: The handle is live and the request pointer is a live NUL-terminated CString.
        let ptr = unsafe { trajectdb_build_ivf_json(handle, req_c.as_ptr()) };
        assert!(!ptr.is_null(), "build failed: {}", last_error_string());
        // SAFETY: The successful build returned a valid owned NUL-terminated string pointer.
        let summary = unsafe { std::ffi::CStr::from_ptr(ptr) }
            .to_str()
            .unwrap()
            .to_string();
        // SAFETY: `ptr` was returned by the FFI allocator and is freed exactly once.
        unsafe { trajectdb_free_string(ptr) };
        (summary, handle, dir)
    }

    fn last_error_string() -> String {
        // SAFETY: The FFI error accessor returns a valid process-local NUL-terminated string.
        unsafe { std::ffi::CStr::from_ptr(trajectdb_last_error()) }
            .to_string_lossy()
            .into_owned()
    }

    #[test]
    fn test_ffi_build_ivf_metric_aliases_match_rest() {
        for metric in ["l2", "euclidean", "EUCLIDEAN"] {
            let req = format!(r#"{{"metric":"{metric}","nlist":1,"nprobe":1,"items":[{{"trace_id":"00000000000000000000000000000001","vector":[10.0,0.0]}},{{"trace_id":"00000000000000000000000000000002","vector":[1.0,1.0]}}]}}"#);
            let (summary, handle, dir) = build_summary(&req);
            assert_eq!(json::parse(&summary).unwrap().get("metric").and_then(|v| v.as_str()), Some("l2"));
            let q = CString::new(r#"{"vector":[1.0,0.0],"k":1,"nprobe":1}"#).unwrap();
            // SAFETY: The handle is live and the query pointer is a live NUL-terminated CString.
            let ptr = unsafe { trajectdb_vector_search_json(handle, q.as_ptr()) };
            assert!(!ptr.is_null(), "search failed: {}", last_error_string());
            // SAFETY: The successful search returned a valid owned NUL-terminated string pointer.
            let result = unsafe { std::ffi::CStr::from_ptr(ptr) }.to_str().unwrap().to_string();
            // SAFETY: `ptr` and `handle` are live FFI objects, each released exactly once.
            unsafe { trajectdb_free_string(ptr); trajectdb_close(handle) };
            let parsed = json::parse(&result).unwrap();
            assert_eq!(parsed.get("hits").and_then(|v| v.as_array()).unwrap().len(), 1);
            assert_eq!(parsed.get("hits").and_then(|v| v.as_array()).and_then(|a| a.first()).and_then(|v| v.get("trace_id")).and_then(|v| v.as_str()), Some("00000000000000000000000000000002"));
            let _ = std::fs::remove_dir_all(dir);
        }
        for metric in ["dot", "ip"] {
            let req = format!(r#"{{"metric":"{metric}","nlist":1,"nprobe":1,"items":[{{"trace_id":"00000000000000000000000000000001","vector":[1.0,0.0]}},{{"trace_id":"00000000000000000000000000000002","vector":[5.0,5.0]}}]}}"#);
            let (summary, handle, dir) = build_summary(&req);
            assert_eq!(json::parse(&summary).unwrap().get("metric").and_then(|v| v.as_str()), Some("dot"));
            let q = CString::new(r#"{"vector":[1.0,0.0],"k":1,"nprobe":1}"#).unwrap();
            // SAFETY: The handle is live and the query pointer is a live NUL-terminated CString.
            let ptr = unsafe { trajectdb_vector_search_json(handle, q.as_ptr()) };
            assert!(!ptr.is_null(), "search failed: {}", last_error_string());
            // SAFETY: The successful search returned a valid owned NUL-terminated string pointer.
            let result = unsafe { std::ffi::CStr::from_ptr(ptr) }.to_str().unwrap().to_string();
            // SAFETY: `ptr` and `handle` are live FFI objects, each released exactly once.
            unsafe { trajectdb_free_string(ptr); trajectdb_close(handle) };
            let parsed = json::parse(&result).unwrap();
            assert_eq!(parsed.get("hits").and_then(|v| v.as_array()).and_then(|a| a.first()).and_then(|v| v.get("trace_id")).and_then(|v| v.as_str()), Some("00000000000000000000000000000002"));
            let _ = std::fs::remove_dir_all(dir);
        }
        let (summary, handle, dir) = build_summary(r#"{"nlist":1,"nprobe":1,"items":[{"vector":[1.0,0.0]},{"vector":[0.0,1.0]}]}"#);
        assert_eq!(json::parse(&summary).unwrap().get("metric").and_then(|v| v.as_str()), Some("cosine"));
        // SAFETY: `handle` is a live pointer from `build_summary` and is closed exactly once.
        unsafe { trajectdb_close(handle) };
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn test_ffi_build_ivf_refuses_unknown_or_non_string_metric() {
        let (_summary, handle, dir) = build_summary(r#"{"metric":"cosine","nlist":1,"nprobe":1,"items":[{"trace_id":"00000000000000000000000000000001","vector":[1.0,0.0]},{"trace_id":"00000000000000000000000000000002","vector":[0.0,1.0]}]}"#);
        for bad in [r#"{"metric":"manhattan","nlist":1,"items":[{"vector":[1.0,0.0]}]}"#, r#"{"metric":2,"nlist":1,"items":[{"vector":[1.0,0.0]}]}"#] {
            let req = CString::new(bad).unwrap();
            // SAFETY: The handle is live and the request pointer is a live NUL-terminated CString.
            let ptr = unsafe { trajectdb_build_ivf_json(handle, req.as_ptr()) };
            assert!(ptr.is_null(), "invalid metric unexpectedly built");
            assert!(last_error_string().contains("metric"));
        }
        let q = CString::new(r#"{"vector":[1.0,0.0],"k":1,"require_index":"ivf"}"#).unwrap();
        // SAFETY: The handle is live and the query pointer is a live NUL-terminated CString.
        let ptr = unsafe { trajectdb_vector_search_json(handle, q.as_ptr()) };
        assert!(!ptr.is_null(), "existing index was replaced after invalid build");
        // SAFETY: `ptr` and `handle` are live FFI objects, each released exactly once.
        unsafe { trajectdb_free_string(ptr); trajectdb_close(handle) };
        let _ = std::fs::remove_dir_all(dir);
    }
}
