//! Panic-Safe Zero-Dependency C-ABI for Embedded TrajectDB ("SQLite / DuckDB for AI Agents").
//!
//! Exposes the full TrajectDB SQL/ATQL, Merkle-DAG, Eval LSM, FST full-text, and disk-paged
//! IVF-RaBitQ vector engine directly in-process via `libtrajectdb.{dylib,so,dll}` with zero
//! server processes, zero network hops, and zero additional crate dependencies (`0 CVEs`).

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::ffi::{CStr, CString};
use std::fs;
use std::os::raw::c_char;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::codec::json::{self, JsonValue};
use crate::engine::{DbConfig, TrajectDb};
use crate::error::{DbError, Result};
use crate::model::ids::{SpanId, TraceId};
use crate::model::span::Span;
use crate::storage::bundle::{pack_dir_to_tdb, unpack_tdb_to_dir};
use crate::storage::ivf_vector::{IvfBuildConfig, IvfVectorItem};
use crate::storage::vector::DistanceMetric;

static EMBEDDED_WORK_SEQ: AtomicU64 = AtomicU64::new(0);
static VERSION_CSTR: &[u8] = concat!(env!("CARGO_PKG_VERSION"), "\0").as_bytes();

thread_local! {
    static LAST_ERROR: RefCell<Option<CString>> = const { RefCell::new(None) };
}

fn set_last_error(msg: impl AsRef<str>) {
    let clean = msg.as_ref().replace('\0', " ");
    LAST_ERROR.with(|slot| {
        *slot.borrow_mut() = CString::new(clean).ok();
    });
}

fn clear_last_error() {
    LAST_ERROR.with(|slot| {
        *slot.borrow_mut() = None;
    });
}

fn cstr_to_str<'a>(ptr: *const c_char, name: &str) -> Result<&'a str> {
    if ptr.is_null() {
        return Err(DbError::InvalidArgument(format!("{name} pointer is null")));
    }
    // SAFETY: Caller passed a valid NUL-terminated C string pointer.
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
        tdb_path: PathBuf,
        work_dir: PathBuf,
        lock_path: PathBuf,
    },
}

/// Opaque embedded handle owned across the C-ABI boundary.
pub struct TrajectDbHandle {
    db: Option<TrajectDb>,
    mode: HandleMode,
    save_lock: std::sync::Mutex<()>,
    closed: bool,
}

impl TrajectDbHandle {
    fn open_embedded(path_str: &str) -> Result<Self> {
        let trimmed = path_str.trim();
        if trimmed.is_empty() {
            return Err(DbError::InvalidArgument("path must not be empty".into()));
        }
        let seq = EMBEDDED_WORK_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();

        if trimmed == ":memory:" {
            let work_dir = std::env::temp_dir().join(format!("trajectdb_mem_{pid}_{seq}"));
            fs::create_dir_all(&work_dir)?;
            let mut cfg = DbConfig::new(&work_dir);
            cfg.wal_sync_mode = crate::storage::wal::SyncMode::Buffered;
            let db = TrajectDb::open(cfg)?;
            return Ok(Self {
                db: Some(db),
                mode: HandleMode::Memory { work_dir },
                save_lock: std::sync::Mutex::new(()),
                closed: false,
            });
        }

        let p = Path::new(trimmed);
        if p.extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("tdb"))
        {
            let tdb_path = p.to_path_buf();
            let parent = tdb_path
                .parent()
                .filter(|d| !d.as_os_str().is_empty())
                .map(Path::to_path_buf)
                .unwrap_or_else(std::env::temp_dir);
            fs::create_dir_all(&parent)?;
            let stem = tdb_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("agent");
            // Acquire an exclusive lockfile so two handles can never clobber the same `.tdb`!
            let lock_path = parent.join(format!(".{stem}.tdb.lock"));
            let mut lock_file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&lock_path)
                .map_err(|_| {
                    DbError::Storage(format!(
                        ".tdb file '{}' is already locked by another active handle (lock: {})",
                        tdb_path.display(),
                        lock_path.display()
                    ))
                })?;
            let _ = std::io::Write::write_all(&mut lock_file, format!("pid={pid}\n").as_bytes());
            drop(lock_file);

            let work_dir = parent.join(format!(".{stem}.tdb.work.{pid}.{seq}"));
            if let Err(e) = fs::create_dir_all(&work_dir) {
                let _ = fs::remove_file(&lock_path);
                return Err(e.into());
            }
            if tdb_path.exists()
                && let Err(e) = unpack_tdb_to_dir(&tdb_path, &work_dir)
            {
                let _ = fs::remove_dir_all(&work_dir);
                let _ = fs::remove_file(&lock_path);
                return Err(e);
            }
            let db = match TrajectDb::open(DbConfig::new(&work_dir)) {
                Ok(db) => db,
                Err(e) => {
                    let _ = fs::remove_dir_all(&work_dir);
                    let _ = fs::remove_file(&lock_path);
                    return Err(e);
                }
            };
            return Ok(Self {
                db: Some(db),
                mode: HandleMode::SingleFile {
                    tdb_path,
                    work_dir,
                    lock_path,
                },
                save_lock: std::sync::Mutex::new(()),
                closed: false,
            });
        }

        let db = TrajectDb::open_path(p)?;
        Ok(Self {
            db: Some(db),
            mode: HandleMode::Directory,
            save_lock: std::sync::Mutex::new(()),
            closed: false,
        })
    }

    fn db_ref(&self) -> Result<&TrajectDb> {
        self.db
            .as_ref()
            .ok_or_else(|| DbError::InvalidArgument("TrajectDbHandle already closed".into()))
    }

    fn save(&self) -> Result<()> {
        let _guard = self.save_lock.lock().unwrap_or_else(|e| e.into_inner());
        let db = self.db_ref()?;
        db.flush()?;
        db.custom_tables().flush_all()?;
        if let HandleMode::SingleFile {
            ref tdb_path,
            ref work_dir,
            ..
        } = self.mode
        {
            let _ = pack_dir_to_tdb(work_dir, tdb_path)?;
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
        match &self.mode {
            HandleMode::Directory => {}
            HandleMode::Memory { work_dir } => {
                let _ = fs::remove_dir_all(work_dir);
            }
            HandleMode::SingleFile {
                tdb_path,
                work_dir,
                lock_path,
            } => {
                if save_res.is_ok() {
                    if let Err(e) = pack_dir_to_tdb(work_dir, tdb_path) {
                        // Preserve `work_dir` on save failure so unsaved data is NEVER lost!
                        save_res = Err(e);
                    } else {
                        let _ = fs::remove_dir_all(work_dir);
                    }
                }
                let _ = fs::remove_file(lock_path);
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
    LAST_ERROR.with(|slot| match slot.borrow().as_ref() {
        Some(cs) => cs.as_ptr(),
        None => ptr::null(),
    })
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
        let p = cstr_to_str(path, "path")?;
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
        let h = unsafe { &*handle };
        let sql_str = cstr_to_str(sql, "sql")?;
        let qr = h.db_ref()?.query(sql_str)?;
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
        let h = unsafe { &*handle };
        let raw = cstr_to_str(spans_json, "spans_json")?;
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
        h.db_ref()?.ingest_spans(spans)?;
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
        let h = unsafe { &*handle };
        let raw = cstr_to_str(req_json, "req_json")?;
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
        for it in items_arr {
            let m = it
                .as_object()
                .ok_or_else(|| DbError::InvalidArgument("each IVF item must be JSON object".into()))?;
            let tid = m
                .get("trace_id")
                .and_then(|v| v.as_str())
                .map(|s| TraceId::parse_lossless(s).0)
                .unwrap_or_else(TraceId::new_random);
            let sid = m
                .get("span_id")
                .and_then(|v| v.as_str())
                .map(|s| SpanId::parse_lossless(s).0)
                .unwrap_or_else(SpanId::new_random);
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
        let metric = match obj
            .get("metric")
            .and_then(|v| v.as_str())
            .unwrap_or("cosine")
            .to_ascii_lowercase()
            .as_str()
        {
            "l2" => DistanceMetric::L2,
            "dot" => DistanceMetric::Dot,
            _ => DistanceMetric::Cosine,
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
        let sum = h.db_ref()?.build_ivf_vector_index(&items, &cfg)?;
        let mut out = BTreeMap::new();
        out.insert("dim".into(), JsonValue::Int(sum.dim as i64));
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

/// Search the disk-paged `.tivf` (or HNSW fallback) vector index in-process.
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
        let h = unsafe { &*handle };
        let raw = cstr_to_str(req_json, "req_json")?;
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
            q.push(f as f32);
        }
        let k = obj
            .get("k")
            .and_then(|v| v.as_i64())
            .unwrap_or(10)
            .clamp(1, 10_000) as usize;
        let nprobe = obj
            .get("nprobe")
            .and_then(|v| v.as_i64())
            .unwrap_or(0)
            .max(0) as usize;
        let tenant_id = obj.get("tenant_id").and_then(|v| v.as_str());
        let (hits, stats) = h.db_ref()?.search_vector_ivf(&q, k, nprobe, tenant_id)?;

        let hits_json: Vec<JsonValue> = hits
            .into_iter()
            .map(|hit| {
                let mut m = BTreeMap::new();
                m.insert("trace_id".into(), JsonValue::String(hit.trace_id.to_hex()));
                m.insert("span_id".into(), JsonValue::String(hit.span_id.to_hex()));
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
        let h = unsafe { &*handle };
        let stats = h.db_ref()?.stats()?;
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
        let src = cstr_to_str(src_dir, "src_dir")?;
        let out = cstr_to_str(out_tdb, "out_tdb")?;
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
        let tdb = cstr_to_str(tdb_path, "tdb_path")?;
        let dst = cstr_to_str(dst_dir, "dst_dir")?;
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
