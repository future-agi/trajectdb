//! Production Database Operational Primitives:
//! - Hot Consistent Snapshot Backup & BLAKE3-Verified Restore (`BACKUP TO` / `RESTORE FROM`)
//! - Persisted Materialized Views (`CREATE MATERIALIZED VIEW`, `REFRESH`, `DROP`)
//! - ClickHouse `system.query_log` / Postgres `pg_stat_statements` Query Audit Log.

use std::collections::{BTreeMap, HashSet};
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{atomic::{AtomicPtr, Ordering}, Mutex};

use crate::codec::json::{self, JsonValue};
use crate::crypto::blake3::Blake3Hasher;
use crate::error::{DbError, Result};
use crate::model::ids::{now_unix_nanos, Hash256};

const STREAM_BUF_BYTES: usize = 64 * 1024;
pub const DATA_DIR_LOCK_FILE: &str = ".trajectdb.lock";

#[cfg(unix)]
unsafe extern "C" {
    fn flock(fd: i32, operation: i32) -> i32;
}

#[cfg(unix)]
const LOCK_EX: i32 = 2;
#[cfg(unix)]
const LOCK_NB: i32 = 4;
#[cfg(unix)]
const LOCK_UN: i32 = 8;

#[cfg(unix)]
pub(crate) fn try_flock_exclusive(file: &File) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    // SAFETY: the borrowed file keeps the descriptor valid for the call.
    if unsafe { flock(file.as_raw_fd(), LOCK_EX | LOCK_NB) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

struct DataDirLockRegistry {
    pid: u32,
    paths: Mutex<HashSet<PathBuf>>,
}

// A child after fork must never lock a mutex inherited while another thread held it. Replacing
// the registry on the first call in that child gives it a fresh, process-local set.
static DATA_DIR_LOCK_REGISTRY: AtomicPtr<DataDirLockRegistry> = AtomicPtr::new(std::ptr::null_mut());

fn active_data_dir_locks() -> &'static DataDirLockRegistry {
    let pid = std::process::id();
    loop {
        let current = DATA_DIR_LOCK_REGISTRY.load(Ordering::Acquire);
        if current.is_null() {
            let fresh = Box::into_raw(Box::new(DataDirLockRegistry {
                pid,
                paths: Mutex::new(HashSet::new()),
            }));
            if DATA_DIR_LOCK_REGISTRY
                .compare_exchange(current, fresh, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                // SAFETY: registry allocations live until process exit.
                return unsafe { &*fresh };
            }
            // SAFETY: the failed CAS allocation was never published.
            unsafe { drop(Box::from_raw(fresh)); }
            continue;
        }
        // SAFETY: registry allocations are intentionally never freed.
        let registry = unsafe { &*current };
        if registry.pid == pid {
            return registry;
        }
        let fresh = Box::into_raw(Box::new(DataDirLockRegistry {
            pid,
            paths: Mutex::new(HashSet::new()),
        }));
        if DATA_DIR_LOCK_REGISTRY
            .compare_exchange(current, fresh, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            // SAFETY: child replaced inherited registry before accessing its mutex.
            return unsafe { &*fresh };
        }
        // SAFETY: the failed CAS allocation was never published.
        unsafe { drop(Box::from_raw(fresh)); }
    }
}

/// Exclusive OS-level + in-process data-directory lock guard backed by
/// `<data_dir>/.trajectdb.lock`. On Unix the OS lock is `flock(LOCK_EX | LOCK_NB)`; on Windows
/// it is the lock file opened without write or delete sharing, so a second opener fails with
/// `ERROR_SHARING_VIOLATION`.
///
/// Prevents offline CLI tools (`migrate`, `backup`, `restore`) or duplicate server processes
/// from mutating a live TrajectDB data directory concurrently. Automatically released on
/// `Drop` (and instantaneously released by the OS kernel on `SIGKILL`).
#[derive(Debug)]
pub struct DataDirLock {
    /// The open lock file. Unix unlocks it in `Drop`; on Windows the open handle itself is the
    /// lock, held until this field is dropped, so nothing reads it there.
    #[cfg_attr(not(unix), allow(dead_code))]
    lock_file: File,
    canonical_lock_path: PathBuf,
    /// The process that took the lock. A forked child shares the open lock file with its parent
    /// and must not unlock it.
    #[cfg(unix)]
    owner_pid: u32,
}

/// `FILE_SHARE_READ`: other handles may read the lock file (for the PID line in the error
/// message) but not write or delete it while this handle is open.
#[cfg(windows)]
const FILE_SHARE_READ: u32 = 0x0000_0001;
#[cfg(windows)]
const ERROR_SHARING_VIOLATION: i32 = 32;

fn data_dir_locked_in_process_error(dir: &Path, lock_path: &Path) -> DbError {
    DbError::Storage(format!(
        "data directory '{}' is already locked by an active TrajectDB handle in this process ({}); use --url against a running server instead of --data-dir",
        dir.display(),
        lock_path.display()
    ))
}

#[cfg(any(unix, windows))]
fn data_dir_locked_by_other_process_error(dir: &Path, lock_path: &Path) -> DbError {
    let holder_info = fs::read_to_string(lock_path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "another live process".to_string());
    DbError::Storage(format!(
        "data directory '{}' is locked by {} ({}); stop the server or use --url instead of --data-dir",
        dir.display(),
        holder_info,
        lock_path.display()
    ))
}

impl DataDirLock {
    /// Acquire an exclusive non-blocking lock on `<dir>/.trajectdb.lock`, creating `dir` if needed.
    pub fn acquire(dir: impl AsRef<Path>) -> Result<Self> {
        let dir = dir.as_ref();
        fs::create_dir_all(dir)?;
        Self::acquire_existing_dir(dir)
    }

    /// Acquire an exclusive non-blocking lock on `<dir>/.trajectdb.lock` when `dir` already exists.
    pub fn acquire_existing_dir(dir: &Path) -> Result<Self> {
        let lock_path = dir.join(DATA_DIR_LOCK_FILE);
        let mut options = OpenOptions::new();
        options.create(true).read(true).write(true).truncate(false);
        // Windows: the open itself is the cross-process lock (see `DataDirLock`).
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options.share_mode(FILE_SHARE_READ);
        }
        let opened = options.open(&lock_path);
        #[cfg(windows)]
        if let Err(ref e) = opened
            && e.raw_os_error() == Some(ERROR_SHARING_VIOLATION)
        {
            // Another handle holds the lock. Report it the same way the Unix path does:
            // this process first, else another process.
            let canon = fs::canonicalize(&lock_path).unwrap_or_else(|_| lock_path.clone());
            let held_here = active_data_dir_locks()
                .paths
                .lock()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?
                .contains(&canon);
            return Err(if held_here {
                data_dir_locked_in_process_error(dir, &lock_path)
            } else {
                data_dir_locked_by_other_process_error(dir, &lock_path)
            });
        }
        let mut f = opened?;
        let canon = fs::canonicalize(&lock_path).unwrap_or_else(|_| lock_path.clone());

        // 1. In-process duplicate-open guard (also covers non-Unix platforms).
        {
            let mut held = active_data_dir_locks()
                .paths
                .lock()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            if held.contains(&canon) {
                return Err(data_dir_locked_in_process_error(dir, &lock_path));
            }
            // 2. OS-level non-blocking exclusive flock across processes.
            #[cfg(unix)]
            if try_flock_exclusive(&f).is_err() {
                return Err(data_dir_locked_by_other_process_error(dir, &lock_path));
            }
            held.insert(canon.clone());
        }

        // Write current PID metadata for diagnostics (best-effort; never unlink on Drop to avoid flock inode races).
        let _ = f.set_len(0);
        let _ = f.seek(SeekFrom::Start(0));
        let _ = writeln!(f, "pid={}", std::process::id());
        let _ = f.sync_data();

        Ok(Self {
            lock_file: f,
            canonical_lock_path: canon,
            #[cfg(unix)]
            owner_pid: std::process::id(),
        })
    }
}

impl Drop for DataDirLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            if std::process::id() != self.owner_pid {
                // Forked child: only close the descriptor. The parent still owns the lock, and
                // the mutex may have been held by another thread at fork time.
                if let Ok(mut held) = active_data_dir_locks().paths.try_lock() {
                    held.remove(&self.canonical_lock_path);
                }
                return;
            }
            // SAFETY: `self.lock_file` holds an open file descriptor until `Drop` finishes;
            // `flock(fd, LOCK_UN)` is a best-effort advisory unlock.
            let _ = unsafe { flock(self.lock_file.as_raw_fd(), LOCK_UN) };
        }
        if let Ok(mut held) = active_data_dir_locks().paths.lock() {
            held.remove(&self.canonical_lock_path);
        }
    }
}

#[cfg(test)]
std::thread_local! {
    /// Views decoded on this thread, rows included.
    pub(crate) static DECODED_VIEWS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Persisted Materialized View definition + pre-computed rows (ClickHouse / Postgres style).
#[derive(Debug, Clone)]
pub struct MaterializedView {
    pub name: String,
    pub query_sql: String,
    pub columns: Vec<String>,
    pub rows: Vec<Vec<JsonValue>>,
    pub created_ns: u64,
    pub last_refreshed_ns: u64,
    /// Owning RBAC role (`None` for superuser/admin-created views). Refresh ALWAYS executes under
    /// `owner_role` so an admin refresh NEVER escalates a tenant view to cross-tenant rows!
    pub owner_role: Option<String>,
}

impl MaterializedView {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("name".into(), JsonValue::String(self.name.clone()));
        m.insert("query_sql".into(), JsonValue::String(self.query_sql.clone()));
        m.insert(
            "columns".into(),
            JsonValue::Array(self.columns.iter().map(|c| JsonValue::String(c.clone())).collect()),
        );
        m.insert(
            "rows".into(),
            JsonValue::Array(
                self.rows
                    .iter()
                    .map(|r| JsonValue::Array(r.clone()))
                    .collect(),
            ),
        );
        m.insert("row_count".into(), JsonValue::Int(self.rows.len() as i64));
        m.insert("created_ns".into(), JsonValue::Int(self.created_ns as i64));
        m.insert(
            "last_refreshed_ns".into(),
            JsonValue::Int(self.last_refreshed_ns as i64),
        );
        if let Some(ref owner) = self.owner_role {
            m.insert("owner_role".into(), JsonValue::String(owner.clone()));
        }
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let name = v
            .get("name")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::InvalidArgument("materialized view missing name".into()))?
            .to_string();
        let query_sql = v
            .get("query_sql")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let columns = v
            .get("columns")
            .and_then(|x| x.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|c| c.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        let rows = v
            .get("rows")
            .and_then(|x| x.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|r| r.as_array().map(|vals| vals.to_vec()))
                    .collect()
            })
            .unwrap_or_default();
        Ok(Self {
            name,
            query_sql,
            columns,
            rows,
            created_ns: v
                .get("created_ns")
                .and_then(|x| x.as_u64())
                .unwrap_or_else(now_unix_nanos),
            last_refreshed_ns: v
                .get("last_refreshed_ns")
                .and_then(|x| x.as_u64())
                .unwrap_or_else(now_unix_nanos),
            owner_role: v
                .get("owner_role")
                .and_then(|x| x.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_ascii_lowercase()),
        })
    }

    pub fn encode_bin(&self) -> Vec<u8> {
        self.to_json().to_canonical_string().into_bytes()
    }

    pub fn decode_bin(data: &[u8]) -> Result<Self> {
        #[cfg(test)]
        DECODED_VIEWS.set(DECODED_VIEWS.get() + 1);
        let s = std::str::from_utf8(data).map_err(|e| DbError::Codec(e.to_string()))?;
        Self::from_json(&json::parse(s)?)
    }

    /// Decode a stored view without its rows: the view with `rows` left empty, and how many rows
    /// it holds. [`Self::encode_bin`] writes `row_count` and every other key before `rows`; a
    /// text in any other layout is decoded in full.
    pub(crate) fn decode_without_rows(data: &[u8]) -> Result<(Self, usize)> {
        if let Some((head, _)) = crate::storage::relations::split_before_rows(data)
            && let Some(row_count) = head.get("row_count").and_then(|n| n.as_u64())
        {
            return Ok((Self::from_json(&head)?, row_count as usize));
        }
        let mut view = Self::decode_bin(data)?;
        let row_count = std::mem::take(&mut view.rows).len();
        Ok((view, row_count))
    }

    /// Extract only `owner_role` from an encoded [`MaterializedView`] JSON object without
    /// deserializing its `rows` array. Canonical JSON emitted by [`Self::encode_bin`] stores
    /// top-level keys in lexicographical order, so `"owner_role"` always precedes `"rows"`; when
    /// canonical ordering is observed and `"rows"` is reached first, scanning stops immediately
    /// without touching the row payload. Non-canonical JSON falls back to zero-allocation value
    /// skipping so any trailing `"owner_role"` is still found.
    pub fn decode_owner_role_header(data: &[u8]) -> Result<Option<String>> {
        let s = std::str::from_utf8(data).map_err(|e| DbError::Codec(e.to_string()))?;
        let bytes = s.as_bytes();
        let skip_ws = |mut i: usize| -> usize {
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            i
        };
        let scan_string_end = |start: usize| -> Result<usize> {
            if bytes.get(start) != Some(&b'"') {
                return Err(DbError::Codec("expected JSON string".into()));
            }
            let mut i = start + 1;
            while i < bytes.len() {
                match bytes[i] {
                    b'\\' => {
                        i += 2;
                    }
                    b'"' => return Ok(i + 1),
                    _ => i += 1,
                }
            }
            Err(DbError::Codec("unterminated JSON string".into()))
        };
        let skip_value = |start: usize| -> Result<usize> {
            let i = skip_ws(start);
            let Some(&b) = bytes.get(i) else {
                return Err(DbError::Codec("unexpected EOF in JSON value".into()));
            };
            match b {
                b'"' => scan_string_end(i),
                b'{' | b'[' => {
                    let mut depth = 0usize;
                    let mut cur = i;
                    while cur < bytes.len() {
                        match bytes[cur] {
                            b'"' => cur = scan_string_end(cur)?,
                            b'{' | b'[' => {
                                depth += 1;
                                cur += 1;
                            }
                            b'}' | b']' => {
                                depth = depth.saturating_sub(1);
                                cur += 1;
                                if depth == 0 {
                                    return Ok(cur);
                                }
                            }
                            _ => cur += 1,
                        }
                    }
                    Err(DbError::Codec("unterminated JSON container".into()))
                }
                _ => {
                    let mut cur = i;
                    while cur < bytes.len()
                        && !bytes[cur].is_ascii_whitespace()
                        && bytes[cur] != b','
                        && bytes[cur] != b'}'
                    {
                        cur += 1;
                    }
                    Ok(cur)
                }
            }
        };

        let mut pos = skip_ws(0);
        if bytes.get(pos) != Some(&b'{') {
            return Err(DbError::Codec("materialized view header is not a JSON object".into()));
        }
        pos += 1;
        let mut prev_key: Option<String> = None;
        let mut strictly_sorted = true;
        let mut canonical_header_mask: u8 = 0;
        loop {
            pos = skip_ws(pos);
            match bytes.get(pos) {
                Some(&b'}') => return Ok(None),
                Some(&b'"') => {}
                _ => return Err(DbError::Codec("malformed materialized view header".into())),
            }
            let key_end = scan_string_end(pos)?;
            let raw_key = &s[pos..key_end];
            let key = if raw_key.contains('\\') {
                json::parse(raw_key)?
                    .as_str()
                    .ok_or_else(|| DbError::Codec("invalid JSON key".into()))?
                    .to_string()
            } else {
                raw_key[1..raw_key.len() - 1].to_string()
            };
            if let Some(ref pk) = prev_key
                && key.as_str() <= pk.as_str()
            {
                strictly_sorted = false;
            }
            match key.as_str() {
                "columns" => canonical_header_mask |= 1 << 0,
                "created_ns" => canonical_header_mask |= 1 << 1,
                "last_refreshed_ns" => canonical_header_mask |= 1 << 2,
                "name" => canonical_header_mask |= 1 << 3,
                "query_sql" => canonical_header_mask |= 1 << 4,
                "row_count" => canonical_header_mask |= 1 << 5,
                _ => {}
            }
            pos = skip_ws(key_end);
            if bytes.get(pos) != Some(&b':') {
                return Err(DbError::Codec("expected colon in materialized view header".into()));
            }
            pos = skip_ws(pos + 1);
            if key == "owner_role" {
                let val_end = skip_value(pos)?;
                let v = json::parse(&s[pos..val_end])?;
                return Ok(v
                    .as_str()
                    .filter(|owner| !owner.is_empty())
                    .map(|owner| owner.to_ascii_lowercase()));
            }
            // In canonical JSON emitted by `encode_bin`, all 6 non-row header keys appear in
            // lexicographical order before `"rows"`, and `"owner_role"` (when present) precedes
            // `"query_sql"`, `"row_count"`, and `"rows"`.
            if key == "rows" && strictly_sorted && canonical_header_mask == 0b11_1111 {
                return Ok(None);
            }
            pos = skip_value(pos)?;
            pos = skip_ws(pos);
            prev_key = Some(key);
            match bytes.get(pos) {
                Some(&b',') => pos += 1,
                Some(&b'}') => return Ok(None),
                _ => return Err(DbError::Codec("expected comma or closing brace in materialized view header".into())),
            }
        }
    }
}

/// Entry recorded in TrajectDB's `query_log` (Postgres `pg_stat_statements` / ClickHouse `system.query_log`).
#[derive(Debug, Clone)]
pub struct QueryLogEntry {
    pub timestamp_ns: u64,
    pub sql: String,
    pub elapsed_ms: f64,
    pub row_count: usize,
    pub segments_scanned: usize,
    pub segments_pruned: usize,
    pub fast_path: bool,
    pub cache_hit: bool,
}

impl QueryLogEntry {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("timestamp_ns".into(), JsonValue::Int(self.timestamp_ns as i64));
        m.insert("sql".into(), JsonValue::String(self.sql.clone()));
        m.insert("elapsed_ms".into(), JsonValue::Float(self.elapsed_ms));
        m.insert("row_count".into(), JsonValue::Int(self.row_count as i64));
        m.insert(
            "segments_scanned".into(),
            JsonValue::Int(self.segments_scanned as i64),
        );
        m.insert(
            "segments_pruned".into(),
            JsonValue::Int(self.segments_pruned as i64),
        );
        m.insert("fast_path".into(), JsonValue::Bool(self.fast_path));
        m.insert("cache_hit".into(), JsonValue::Bool(self.cache_hit));
        JsonValue::Object(m)
    }
}

#[derive(Debug, Clone)]
pub struct BackupReport {
    pub backup_dir: String,
    pub files_copied: usize,
    pub total_bytes: u64,
    pub created_ns: u64,
}

impl BackupReport {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("backup_dir".into(), JsonValue::String(self.backup_dir.clone()));
        m.insert("files_copied".into(), JsonValue::Int(self.files_copied as i64));
        m.insert("total_bytes".into(), JsonValue::Int(self.total_bytes as i64));
        m.insert("created_ns".into(), JsonValue::Int(self.created_ns as i64));
        JsonValue::Object(m)
    }
}

fn should_skip_backup_rel(rel: &str) -> bool {
    let fname = rel.rsplit('/').next().unwrap_or(rel);
    rel.is_empty()
        || rel == "BACKUP_MANIFEST.json"
        || rel == "kms/attestation.key"
        || rel.ends_with("/kms/attestation.key")
        || rel == "backups"
        || rel.starts_with("backups/")
        || rel.ends_with(".tmp")
        || rel.ends_with(".restore.tmp")
        || rel.ends_with(".lock")
        // VACUUM's private index staging. A directory removed between read_dir
        // and is_dir() is listed as a file.
        || rel.starts_with("indexes/.vacuum-")
        || is_atomic_write_staging(fname)
        || fname == ".DS_Store"
}

/// `<final>.tmp.<pid>.<seq>`: the private file an atomic writer fills and then
/// renames onto `<final>` (`.tidx` and `.tdv` sidecars, the index watermark,
/// custom-table `.ctidx`). Segment merges and background flushes write these
/// outside every lock backup holds, so one listed by capture can be renamed
/// away before it is pinned. It is never live: the published `<final>` is.
fn is_atomic_write_staging(fname: &str) -> bool {
    let mut parts = fname.rsplitn(3, '.');
    let digits = |s: Option<&str>| {
        s.is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
    };
    digits(parts.next())
        && digits(parts.next())
        && parts
            .next()
            .and_then(|rest| rest.strip_suffix(".tmp"))
            .is_some_and(|head| !head.is_empty())
}

/// Name the source path in an I/O error raised while capturing it, so a file that
/// vanishes mid-capture can be identified. The `Io` variant and its kind are kept.
fn with_capture_path(err: DbError, path: &Path) -> DbError {
    match err {
        DbError::Io(e) => DbError::Io(std::io::Error::new(
            e.kind(),
            format!("backup capture of '{}': {e}", path.display()),
        )),
        other => other,
    }
}

/// Segment and evaluation SST files the published catalog references. A
/// concurrent compaction, VACUUM or reader unlinks retired inputs and abandoned
/// merge outputs without holding any lock that backup holds, so only files the
/// manifests list are captured. The manifests are rewritten only under the
/// engine write lock, which online capture excludes.
struct LiveFiles {
    segments: Option<HashSet<String>>,
    ssts: Option<HashSet<String>>,
}

impl LiveFiles {
    fn read(src: &Path) -> Self {
        Self {
            segments: manifest_names(
                &src.join("segments").join("MANIFEST"),
                "next_seg=",
                segment_manifest_name,
            ),
            ssts: manifest_names(
                &src.join("eval_lsm").join("LSM_MANIFEST"),
                "next_id=",
                sst_manifest_name,
            ),
        }
    }

    /// A segment-family file (`X.tseg`, `X.tseg.tdv`, `X.tidx`) or SST that the
    /// catalog does not reference. Everything else is kept, and so is every file
    /// in a directory whose manifest is missing or unrecognized.
    fn retired(&self, rel: &str) -> bool {
        if let Some(name) = rel.strip_prefix("segments/") {
            let Some(live) = &self.segments else {
                return false;
            };
            let segment = match name.strip_suffix(".tidx") {
                Some(stem) if stem.ends_with(".tseg") => stem.to_owned(),
                Some(stem) => format!("{stem}.tseg"),
                None => name.strip_suffix(".tdv").unwrap_or(name).to_owned(),
            };
            return !name.contains('/') && segment.ends_with(".tseg") && !live.contains(&segment);
        }
        if let Some(name) = rel.strip_prefix("eval_lsm/") {
            return self.ssts.as_ref().is_some_and(|live| {
                !name.contains('/') && name.ends_with(".tsst") && !live.contains(name)
            });
        }
        false
    }
}

/// `seg=<file>` and `cold_seg=<file>|<key>|<size>` lines of `segments/MANIFEST`.
fn segment_manifest_name(line: &str) -> Option<&str> {
    line.strip_prefix("seg=").or_else(|| {
        line.strip_prefix("cold_seg=")
            .and_then(|rest| rest.split('|').next())
    })
}

/// `sst=<id>|<level>|<file>` and `remote_sst=<id>|<level>|<file>|<key>|<size>`
/// lines of `eval_lsm/LSM_MANIFEST`.
fn sst_manifest_name(line: &str) -> Option<&str> {
    line.strip_prefix("sst=")
        .or_else(|| line.strip_prefix("remote_sst="))
        .and_then(|rest| rest.split('|').nth(2))
}

/// File names a manifest lists, or `None` when it is missing, unreadable or lacks
/// the header line every writer emits, so nothing is excluded on a guess.
fn manifest_names(
    path: &Path,
    header: &str,
    name: fn(&str) -> Option<&str>,
) -> Option<HashSet<String>> {
    let text = fs::read_to_string(path).ok()?;
    if !text.lines().any(|line| line.trim().starts_with(header)) {
        return None;
    }
    Some(
        text.lines()
            .filter_map(|line| name(line.trim()))
            .map(str::to_owned)
            .collect(),
    )
}

/// `kms/attestation_pq.key` is an AEAD envelope when a master KeyRing sealed it, but a
/// pre-fix data dir without a KeyRing can still hold the same filename in plaintext
/// (`TPQK01` or a raw secret key). A backup must never copy that plaintext signing key, so
/// this check reads the file instead of trusting the name. A read error is returned rather
/// than guessed, so key material is never copied or dropped without the caller knowing.
fn is_plaintext_kms_key_file(src: &Path, rel: &str) -> Result<bool> {
    if rel != "kms/attestation_pq.key" && !rel.ends_with("/kms/attestation_pq.key") {
        return Ok(false);
    }
    let mut bytes = fs::read(src.join(rel))?;
    let plaintext = !crate::crypto::aead::is_aead_envelope(&bytes);
    crate::crypto::aead::zeroize_bytes(&mut bytes);
    Ok(plaintext)
}

/// Preserve policy fields and unrelated records verbatim when relocating tapes.
/// Only the unpublished restore tree receives a rewritten tier manifest.
fn visit_archive_tapes(
    dir: &Path,
    mut map: impl FnMut(&str) -> Result<Option<String>>,
) -> Result<()> {
    use super::tiering::StorageTier;

    let path = dir.join("TIER_MANIFEST.json");
    if !path.try_exists()? {
        return Ok(());
    }
    let mut doc = json::parse(&fs::read_to_string(&path)?)
        .map_err(|e| DbError::Corruption(format!("invalid TIER_MANIFEST.json: {e}")))?;
    let mut changed = false;
    if let JsonValue::Object(root) = &mut doc
        && let Some(JsonValue::Array(records)) = root.get_mut("records")
    {
        for record in records {
            let JsonValue::Object(fields) = record else {
                continue;
            };
            if fields
                .get("tier")
                .and_then(JsonValue::as_str)
                .map(StorageTier::from_str_loose)
                != Some(StorageTier::ArchiveTape)
            {
                continue;
            }
            let raw = fields
                .get("tape_path")
                .and_then(JsonValue::as_str)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| DbError::Corruption("archive tier has no tape path".into()))?;
            if let Some(replacement) = map(raw)? {
                fields.insert("tape_path".into(), JsonValue::String(replacement));
                changed = true;
            }
        }
    }
    if changed {
        let mut staged = File::create(&path)?;
        staged.write_all(doc.to_canonical_string().as_bytes())?;
        staged.sync_all()?;
    }
    Ok(())
}

/// Older snapshots recorded the original tape path but no source root. Match
/// path components against the snapshot inventory, never the host filesystem.
/// A matching basename alone cannot identify an archive from another directory.
fn legacy_tape_entry(raw: &str, seen: &HashSet<String>) -> Result<Option<String>> {
    let path = raw.replace('\\', "/");
    if seen.contains(&path) {
        return Ok(Some(path));
    }
    let mut found = None;
    for (i, _) in path.match_indices('/') {
        let rel = &path[i + 1..];
        if !rel.contains('/') || !seen.contains(rel) {
            continue;
        }
        if found.is_some() {
            return Err(DbError::Corruption(format!(
                "ambiguous archived tape '{raw}' in backup inventory"
            )));
        }
        found = Some(rel.to_owned());
    }
    Ok(found)
}

fn backup_tape_entry(manifest: &JsonValue, original: &str, seen: &HashSet<String>) -> Result<String> {
    // A present map is authoritative even when the requested entry is absent.
    // Only versions without a map can use the historical inventory lookup.
    let rel = if let Some(mapping) = manifest.get("archived_tapes") {
        mapping.get(original).and_then(JsonValue::as_str).map(str::to_owned)
    } else if let Some(root) = manifest.get("source_dir").and_then(JsonValue::as_str)
        && let Ok(local) = Path::new(original).strip_prefix(root)
    {
        Some(local.to_string_lossy().replace('\\', "/"))
    } else {
        legacy_tape_entry(original, seen)?
    }
    .ok_or_else(|| DbError::Corruption(format!("unmapped archived tape '{original}'")))?;
    validate_safe_rel_path(&rel)?;
    if !seen.contains(&rel) {
        return Err(DbError::Corruption(format!(
            "missing archived tape '{rel}' in backup manifest"
        )));
    }
    Ok(rel)
}

fn is_tape(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("ttape"))
}

/// A source-relative name or a name prefixed with a relative data directory
/// identifies a local tape. Reject ambiguous matches. Only custom retention
/// directories outside the reserved tapes/ and backups/ namespaces can fall
/// back to a process-relative path when no local file matches.
fn source_tape_path(src: &Path, raw: &str) -> Result<PathBuf> {
    let path = Path::new(raw);
    let local = src.join(path);
    let resolved = if path.is_absolute() || local.try_exists()? {
        local
    } else if let Some(rel) = path.ancestors().skip(1).find_map(|prefix| {
        // A relative data_dir may be recorded in the tape name, e.g.
        // db/tapes/retention_x.ttape when the source is now /srv/db.
        if !prefix.as_os_str().is_empty() && src.ends_with(prefix) {
            path.strip_prefix(prefix).ok()
        } else {
            None
        }
    }) {
        src.join(rel)
    } else if path.starts_with("tapes") || path.starts_with("backups") {
        return Err(DbError::Corruption(format!("missing archived tape '{raw}'")));
    } else {
        // A custom retention directory can be relative to the working directory.
        path.to_path_buf()
    };
    let canonical = fs::canonicalize(&resolved)
        .map_err(|e| DbError::Corruption(format!("cannot read archived tape '{raw}': {e}")))?;
    if !canonical.is_file() {
        return Err(DbError::Corruption(format!("missing archived tape '{raw}'")));
    }
    if path.is_relative() && path.try_exists()? && fs::canonicalize(path)? != canonical {
        return Err(DbError::Corruption(format!("ambiguous archived tape '{raw}'")));
    }
    Ok(canonical)
}

/// Reserve all in-tree tapes before assigning external names. The first tier
/// record can be external, and a later record can name a previously restored tape.
fn capture_tapes(
    src: &Path,
    sources: &mut BTreeMap<String, PathBuf>,
) -> Result<BTreeMap<String, JsonValue>> {
    let mut paths = BTreeMap::new();
    visit_archive_tapes(src, |raw| {
        if !paths.contains_key(raw) {
            paths.insert(raw.to_owned(), source_tape_path(src, raw)?);
        }
        Ok(None)
    })?;

    let mut mapped = BTreeMap::new();
    let mut external = BTreeMap::<PathBuf, Vec<String>>::new();
    for (raw, path) in paths {
        if let Ok(local) = path.strip_prefix(src) {
            let rel = local.to_string_lossy().replace('\\', "/");
            validate_safe_rel_path(&rel)?;
            if let Some(prior) = sources.get(&rel) {
                if fs::canonicalize(prior)? != path {
                    return Err(DbError::Corruption(format!(
                        "conflicting archived tape sources for '{rel}'"
                    )));
                }
            } else {
                sources.insert(rel.clone(), path);
            }
            mapped.insert(raw, JsonValue::String(rel));
        } else {
            external.entry(path).or_default().push(raw);
        }
    }

    // The destination may be case insensitive even when the source is not.
    let reserved: HashSet<_> = sources.keys()
        .map(|rel| rel.to_lowercase())
        .filter(|rel| rel.starts_with("backups/archived_tapes/"))
        .collect();
    let cap_outside_name = use_short_backup_staging_name();
    let mut next = 0usize;
    for (path, aliases) in external {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| !cap_outside_name || n.len() <= 241)
            .unwrap_or("archive.ttape");
        let rel = loop {
            let candidate = format!("backups/archived_tapes/{next}_{name}");
            next += 1;
            if !reserved.contains(&candidate.to_lowercase()) {
                break candidate;
            }
        };
        validate_safe_rel_path(&rel)?;
        sources.insert(rel.clone(), path);
        for raw in aliases {
            mapped.insert(raw, JsonValue::String(rel.clone()));
        }
    }
    Ok(mapped)
}

fn validate_safe_rel_path(rel: &str) -> Result<()> {
    if rel.is_empty()
        || rel.contains("..")
        || rel.starts_with('/')
        || rel.contains('\\')
        || rel.split('/').any(|c| c.is_empty() || c == ".")
        || rel.contains('\0')
    {
        return Err(DbError::Corruption(format!("unsafe backup path '{rel}'")));
    }
    Ok(())
}

fn use_short_backup_staging_name() -> bool {
    crate::cluster::apply_level::apply_semantics_at_least(
        crate::cluster::apply_level::LEVEL_BACKUP_STAGING_NAME,
    )
}

fn temp_restore_path(dst_file: &Path, staging_name: Option<&str>) -> PathBuf {
    if let Some(name) = staging_name {
        dst_file.with_file_name(name)
    } else {
        let mut os: OsString = dst_file.as_os_str().to_os_string();
        os.push(".restore.tmp");
        PathBuf::from(os)
    }
}

fn sync_directory_tree(dir: &Path) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            sync_directory_tree(&entry.path())?;
        }
    }
    crate::storage::kernel_io::sync_dir(dir)?;
    Ok(())
}

/// Remove private online-backup pin directories left by a terminated process.
///
/// `BackupPins` normally removes its directory on drop. A process terminated
/// while copying a snapshot cannot run that destructor, though, and the hard
/// links (and private metadata copies) would otherwise retain retired data and
/// key material indefinitely. The data-directory lock is held by the caller,
/// so no live online backup can own one of these directories while this sweep
/// runs. Only the exact generated name is accepted and symlinks are ignored.
pub(crate) fn sweep_stale_backup_pins(root: &Path) -> Result<usize> {
    let mut removed = 0usize;
    let prefix = ".backup-pins-";
    let suffix = ".tmp";
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let Some(token) = name.strip_prefix(prefix).and_then(|s| s.strip_suffix(suffix)) else {
            continue;
        };
        if token.len() != 16 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        if !entry.file_type()?.is_dir() {
            continue;
        }
        fs::remove_dir_all(entry.path())?;
        removed += 1;
    }
    if removed > 0 {
        crate::storage::kernel_io::sync_dir(root)?;
    }
    Ok(removed)
}

/// Resolve a path cleanly even if leaf directories do not exist yet, canonicalizing the deepest
/// existing ancestor so parent/child/equality overlap checks cannot be bypassed via symlinks or `..`.
pub(crate) fn resolve_canonical_best_effort(path: &Path) -> Result<PathBuf> {
    if path.exists() {
        return Ok(fs::canonicalize(path)?);
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut suffix = Vec::new();
    let mut cur = abs.as_path();
    while !cur.exists() {
        if let Some(name) = cur.file_name() {
            suffix.push(name.to_os_string());
        }
        match cur.parent() {
            Some(p) if p != cur => cur = p,
            _ => break,
        }
    }
    let mut base = if cur.exists() {
        fs::canonicalize(cur)?
    } else {
        cur.to_path_buf()
    };
    for comp in suffix.into_iter().rev() {
        base.push(comp);
    }
    Ok(base)
}

fn dir_has_any_entries(dir: &Path) -> Result<bool> {
    if !dir.exists() {
        return Ok(false);
    }
    Ok(fs::read_dir(dir)?.next().is_some())
}

/// Return `true` when `dir` looks like an existing TrajectDB data directory (as opposed to an
/// arbitrary user directory like `$HOME` or `/tmp` that must NEVER be swept during restore!).
fn looks_like_trajectdb_data_dir(dir: &Path) -> bool {
    const MARKERS: &[&str] = &[
        "wal",
        "segments",
        "custom_tables",
        "eval_lsm",
        "chunks",
        "indexes",
        "MANIFEST",
        "BACKUP_MANIFEST.json",
        DATA_DIR_LOCK_FILE,
        RESTORE_PREPARE,
        RESTORE_MOVE,
        RESTORE_INSTALL,
        RESTORE_CLEANUP,
        "databases.json",
        "schema_migrations.json",
        "mv_catalog.json",
        "builtin_schema_extensions.json",
    ];
    MARKERS.iter().any(|m| dir.join(m).exists())
}

/// Stream-hash `path` with incremental BLAKE3-256 using a fixed 64 KiB buffer (O(1) RAM!).
fn stream_blake3_file(path: &Path) -> Result<(u64, String)> {
    let mut f = File::open(path)?;
    let mut hasher = Blake3Hasher::new();
    let mut buf = [0u8; STREAM_BUF_BYTES];
    let mut total = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((total, Hash256(hasher.finalize()).to_hex()))
}

/// Stream-copy `src_file` to `dst_tmp` using a fixed 64 KiB buffer while computing incremental
/// BLAKE3-256 and calling `sync_data()` before returning `(bytes_written, blake3_hex)`.
fn stream_copy_and_hash(src_file: &Path, dst_tmp: &Path) -> Result<(u64, String)> {
    stream_reader_and_hash(File::open(src_file)?, dst_tmp)
}

fn stream_reader_to_file_and_hash(
    mut reader: impl Read,
    mut writer: File,
) -> Result<(u64, String)> {
    let mut hasher = Blake3Hasher::new();
    let mut buf = [0u8; STREAM_BUF_BYTES];
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n])?;
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    writer.sync_data()?;
    Ok((total, Hash256(hasher.finalize()).to_hex()))
}

fn stream_reader_and_hash(reader: impl Read, dst_tmp: &Path) -> Result<(u64, String)> {
    stream_reader_to_file_and_hash(reader, File::create(dst_tmp)?)
}

fn stream_reader_and_hash_new(reader: impl Read, dst_tmp: &Path) -> Result<(u64, String)> {
    let writer = OpenOptions::new().write(true).create_new(true).open(dst_tmp)?;
    match stream_reader_to_file_and_hash(reader, writer) {
        Ok(pair) => Ok(pair),
        Err(e) => {
            let _ = fs::remove_file(dst_tmp);
            Err(e)
        }
    }
}

#[cfg(test)]
std::thread_local! {
    static FAIL_BACKUP_MANIFEST: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Exclusive reservation of a fresh destination. Renaming the synchronized temporary
/// manifest publishes the backup and releases the reservation in one operation.
struct PendingManifest {
    file: File,
    path: PathBuf,
    published: bool,
}

impl PendingManifest {
    fn reserve(dst: &Path) -> Result<Self> {
        let path = dst.join("BACKUP_MANIFEST.json.tmp");
        let file = OpenOptions::new().create_new(true).write(true).open(&path)?;
        #[cfg(unix)]
        if let Err(e) = try_flock_exclusive(&file) {
            if e.kind() == std::io::ErrorKind::WouldBlock {
                return Err(backup_destination_in_use(dst));
            }
            if !is_flock_unsupported(&e) {
                let _ = fs::remove_file(&path);
                return Err(e.into());
            }
        }
        let pending = Self { file, path, published: false };
        // Another backup may have committed after our first emptiness check.
        for entry in fs::read_dir(dst)? {
            if entry?.path() != pending.path {
                return Err(backup_destination_in_use(dst));
            }
        }
        Ok(pending)
    }

    fn publish(mut self, dst: &Path, manifest: JsonValue) -> Result<()> {
        #[cfg(test)]
        if FAIL_BACKUP_MANIFEST.take() {
            return Err(std::io::Error::from(std::io::ErrorKind::StorageFull).into());
        }
        self.file.write_all(manifest.to_canonical_string().as_bytes())?;
        self.file.sync_all()?;
        fs::rename(&self.path, dst.join("BACKUP_MANIFEST.json"))?;
        self.published = true;
        crate::storage::kernel_io::sync_dir(dst)?;
        Ok(())
    }
}

impl Drop for PendingManifest {
    fn drop(&mut self) {
        if !self.published {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[cfg(unix)]
fn is_flock_unsupported(err: &std::io::Error) -> bool {
    if err.kind() == std::io::ErrorKind::Unsupported {
        return true;
    }
    #[cfg(target_os = "linux")]
    const UNSUPPORTED_ERRNOS: &[i32] = &[
        37, // ENOLCK
        38, // ENOSYS
        95, // EOPNOTSUPP / ENOTSUP
    ];
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
    const UNSUPPORTED_ERRNOS: &[i32] = &[
        45,  // ENOTSUP
        77,  // ENOLCK
        78,  // ENOSYS
        102, // EOPNOTSUPP
    ];
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd"
    )))]
    const UNSUPPORTED_ERRNOS: &[i32] = &[];

    err.raw_os_error()
        .is_some_and(|code| UNSUPPORTED_ERRNOS.contains(&code))
}

/// Inspect a `BACKUP TO` target directory for migration checkpointing:
/// - `Some(false)` when `dst` does not exist or is an empty directory.
/// - `Some(true)` when `dst` is a directory containing `BACKUP_MANIFEST.json`.
/// - `None` for anything else (non-directory, dangling symlink, non-empty directory without a
///   published manifest) or any I/O error.
pub(crate) fn backup_target_complete(dst: &Path) -> Option<bool> {
    match fs::metadata(dst) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            match fs::symlink_metadata(dst) {
                Err(e2) if e2.kind() == std::io::ErrorKind::NotFound => Some(false),
                _ => None,
            }
        }
        Err(_) => None,
        Ok(meta) => {
            if !meta.is_dir() {
                return None;
            }
            match fs::symlink_metadata(dst.join("BACKUP_MANIFEST.json")) {
                Ok(m) if m.file_type().is_file() => Some(true),
                Ok(_) => None,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    let mut entries = fs::read_dir(dst).ok()?;
                    match entries.next() {
                        None => Some(false),
                        Some(Ok(_)) | Some(Err(_)) => None,
                    }
                }
                Err(_) => None,
            }
        }
    }
}

/// Clear the contents of `dst` if it holds an interrupted backup (`BACKUP_MANIFEST.json.tmp`
/// present, `BACKUP_MANIFEST.json` absent, and no live writer holding the `.tmp` lock), removing
/// `BACKUP_MANIFEST.json.tmp` last.
///
/// Returns `Ok(())` without deleting anything when `BACKUP_MANIFEST.json` exists, `.tmp` is not
/// found, the `.tmp` lock is held (`WouldBlock` on Unix / `ERROR_SHARING_VIOLATION` on Windows),
/// or the filesystem does not support `flock` (`ENOTSUP`, `ENOSYS`, `ENOLCK`). Returns `Err` on
/// any other read, lock, or delete error so callers can retry instead of hiding I/O failures.
pub(crate) fn clear_interrupted_backup(dst: &Path) -> Result<()> {
    let manifest_path = dst.join("BACKUP_MANIFEST.json");
    match fs::symlink_metadata(&manifest_path) {
        Ok(_) => return Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }

    let tmp_path = dst.join("BACKUP_MANIFEST.json.tmp");

    #[cfg(unix)]
    let tmp_lock = {
        let tmp_file = match OpenOptions::new().write(true).open(&tmp_path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        if let Err(e) = try_flock_exclusive(&tmp_file) {
            if e.kind() == std::io::ErrorKind::WouldBlock {
                return Ok(());
            }
            if is_flock_unsupported(&e) {
                eprintln!(
                    "[trajectdb] WARN: skipping interrupted backup cleanup in '{}' because file locking is unsupported: {e}",
                    dst.display()
                );
                return Ok(());
            }
            return Err(e.into());
        }
        // Re-check manifest after locking `.tmp` in case a writer published it right before we
        // acquired the lock on the same inode.
        match fs::symlink_metadata(&manifest_path) {
            Ok(_) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        tmp_file
    };

    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        let tmp_file = match OpenOptions::new().write(true).share_mode(0).open(&tmp_path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION) => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        match fs::symlink_metadata(&manifest_path) {
            Ok(_) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        // Close the unshared handle before removing files on Windows.
        drop(tmp_file);
    }

    #[cfg(not(any(unix, windows)))]
    {
        eprintln!(
            "[trajectdb] WARN: skipping interrupted backup cleanup in '{}' because file locking is unsupported on this platform",
            dst.display()
        );
        return Ok(());
    }

    // Do not delete anything if any nested directory holds its own backup manifest or pending
    // marker; normal backup captures skip such subdirectories.
    for entry in fs::read_dir(dst)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() && subdir_holds_backup_manifest(&entry.path())? {
            return Ok(());
        }
    }

    let tmp_name = std::ffi::OsStr::new("BACKUP_MANIFEST.json.tmp");
    for entry in fs::read_dir(dst)? {
        let entry = entry?;
        if entry.file_name() == tmp_name {
            continue;
        }
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            fs::remove_dir_all(&path)?;
        } else {
            fs::remove_file(&path)?;
        }
    }
    fs::remove_file(&tmp_path)?;
    #[cfg(unix)]
    drop(tmp_lock);
    eprintln!(
        "[trajectdb] INFO: cleared interrupted backup files in '{}' before migration retry",
        dst.display()
    );
    Ok(())
}

fn subdir_holds_backup_manifest(dir: &Path) -> Result<bool> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        if name == "BACKUP_MANIFEST.json" || name == "BACKUP_MANIFEST.json.tmp" {
            return Ok(true);
        }
        if entry.file_type()?.is_dir() && subdir_holds_backup_manifest(&entry.path())? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn backup_destination_in_use(dst: &Path) -> DbError {
    DbError::InvalidArgument(format!(
        "backup destination '{}' is non-empty and was left unchanged. Choose a fresh directory",
        dst.display()
    ))
}

/// Create a BLAKE3-verified consistent snapshot backup of `src_dir` into `backup_dir`,
/// recursively capturing all TrajectDB stores (WAL, `.tseg`/`.tdv`/`.tidx` segments, Merkle
/// `chunks/`, HNSW/fulltext `indexes/`, `eval_lsm/`, `kms/`, `custom_tables/` including all
/// `<table>/*.ctseg`, `manifest.json`, `.snap`, `.wal`, `catalog.json`; `mv_states/` `.bin` &
/// `.wal`; `mv_catalog.json`; `dictionaries/`; `databases.json`; `schema_migrations.json`;
/// and `builtin_schema_extensions.json`) using bounded 64 KiB streaming I/O.
/// Each run requires a new or empty directory. Existing backups remain unchanged.
pub fn create_backup(src_dir: impl AsRef<Path>, backup_dir: impl AsRef<Path>) -> Result<BackupReport> {
    capture_backup(src_dir.as_ref(), backup_dir.as_ref(), false)?.copy()
}

struct BackupPins(PathBuf);

impl Drop for BackupPins {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

enum CapturedSource {
    Path(PathBuf),
    // An open descriptor pins an immutable tape across rename, including
    // external archives on a different filesystem from the data directory.
    Tape(File),
}

struct CapturedFile {
    rel: String,
    source: CapturedSource,
    len: u64,
}

pub(crate) struct BackupSnapshot {
    dst: PathBuf,
    pending: PendingManifest,
    files: Vec<CapturedFile>,
    archived_tapes: BTreeMap<String, JsonValue>,
    staging_name: Option<String>,
    _pins: Option<BackupPins>,
}

/// Immutable parts and append-only streams keep their inode across a rename
/// or unlink. Capture the length too: an active WAL or pack can still grow.
/// Everything else, including small in-place metadata, gets a private copy.
fn can_pin_file(path: &Path) -> bool {
    matches!(path.extension().and_then(|ext| ext.to_str()),
        Some("tseg" | "ctseg" | "tsst" | "tidx" | "tdv" | "tivf" | "didx"
            | "ctidx" | "thnsw" | "pak" | "sst" | "wal" | "log" | "jsonl" | "ddl"))
        || path.file_name().is_some_and(|name| name == "ARCHIVE_INDEX")
        || (path.parent().and_then(Path::file_name).is_some_and(|name| name == "mv_states")
            && path.extension().is_some_and(|ext| ext == "bin"))
}

fn pin_is_append_only(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|ext| ext.to_str()),
        Some("wal" | "log" | "jsonl" | "ddl")
    )
}

#[cfg(test)]
type ListingHook = Box<dyn FnOnce()>;
#[cfg(test)]
type CaptureFileHook = Box<dyn FnMut(&str)>;

#[cfg(test)]
thread_local! {
    static FORCE_HARD_LINK_ERROR: std::cell::Cell<Option<std::io::ErrorKind>> =
        const { std::cell::Cell::new(None) };
    /// Source files removed after listing and before pinning, as a concurrent
    /// unlink would remove them.
    static VANISH_AFTER_LISTING: std::cell::RefCell<Vec<String>> =
        const { std::cell::RefCell::new(Vec::new()) };
    /// Runs once on the capturing thread after the file list is collected and
    /// before files are pinned.
    static AFTER_LISTING_HOOK: std::cell::RefCell<Option<ListingHook>> =
        const { std::cell::RefCell::new(None) };
    /// Runs on the capturing thread after each file is pinned in the capture
    /// loop, receiving its relative path.
    static AFTER_CAPTURE_FILE_HOOK: std::cell::RefCell<Option<CaptureFileHook>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) struct BackupCaptureHookGuard {
    clear_listing: bool,
    clear_capture: bool,
}

#[cfg(test)]
impl Drop for BackupCaptureHookGuard {
    fn drop(&mut self) {
        if self.clear_listing {
            AFTER_LISTING_HOOK.with_borrow_mut(|slot| *slot = None);
        }
        if self.clear_capture {
            AFTER_CAPTURE_FILE_HOOK.with_borrow_mut(|slot| *slot = None);
        }
    }
}

#[cfg(test)]
pub(crate) fn on_after_listing(f: impl FnOnce() + 'static) -> BackupCaptureHookGuard {
    AFTER_LISTING_HOOK.with_borrow_mut(|slot| *slot = Some(Box::new(f)));
    BackupCaptureHookGuard {
        clear_listing: true,
        clear_capture: false,
    }
}

#[cfg(test)]
pub(crate) fn on_after_capture_file(f: impl FnMut(&str) + 'static) -> BackupCaptureHookGuard {
    AFTER_CAPTURE_FILE_HOOK.with_borrow_mut(|slot| *slot = Some(Box::new(f)));
    BackupCaptureHookGuard {
        clear_listing: false,
        clear_capture: true,
    }
}

fn try_hard_link_pin(source: &Path, pin: &Path) -> std::io::Result<()> {
    #[cfg(test)]
    if let Some(kind) = FORCE_HARD_LINK_ERROR.get() {
        return Err(std::io::Error::new(kind, "injected hard_link failure"));
    }
    fs::hard_link(source, pin)
}

/// Atomically create a new pin file (`O_CREAT | O_EXCL`) and stream `source` into it
/// so a fallback copy can never truncate or overwrite an existing pin or hard link.
fn copy_pin_exclusive(source: &Path, pin: &Path, expected_len: u64, append_only: bool) -> Result<()> {
    let mut src = File::open(source)?;
    let mut dst = OpenOptions::new().write(true).create_new(true).open(pin)?;
    let copy_res = if append_only {
        std::io::copy(&mut src.take(expected_len), &mut dst)
    } else {
        std::io::copy(&mut src, &mut dst)
    };
    let copied = match copy_res {
        Ok(n) => n,
        Err(err) => {
            drop(dst);
            let _ = fs::remove_file(pin);
            return Err(err.into());
        }
    };
    if copied != expected_len {
        drop(dst);
        let _ = fs::remove_file(pin);
        return Err(DbError::Storage(format!(
            "backup pin '{}' changed while being captured",
            source.display()
        )));
    }
    Ok(())
}

/// Create an online-backup pin without ever copying over a pin that may have
/// been created by a successful link operation. Some filesystems can report an
/// error after publishing the directory entry, so falling through to a truncating
/// copy could corrupt the source through the newly-created hard link.
fn pin_file(source: &Path, pin: &Path, len: u64) -> Result<()> {
    let append_only = pin_is_append_only(source);
    if can_pin_file(source) {
        match try_hard_link_pin(source, pin) {
            Ok(()) => {}
            Err(error) => {
                // Some filesystems can publish the directory entry before
                // returning an error. In that case the destination is already
                // our hard link and must not be copied over.
                if same_file(source, pin).unwrap_or(false) {
                    // Keep the successfully-created link.
                } else if error.kind() != std::io::ErrorKind::AlreadyExists {
                    // Atomic O_CREAT|O_EXCL copy handles filesystems where hard_link
                    // returns EPERM / EXDEV / Unsupported without an overwrite race.
                    copy_pin_exclusive(source, pin, len, append_only)?;
                } else {
                    return Err(error.into());
                }
            }
        }
    } else {
        copy_pin_exclusive(source, pin, len, append_only)?;
    }
    if !append_only && fs::metadata(pin)?.len() != len {
        return Err(DbError::Storage(format!(
            "backup pin '{}' changed while being captured",
            source.display()
        )));
    }
    Ok(())
}

#[cfg(unix)]
pub(crate) fn same_file(a: &Path, b: &Path) -> std::io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let am = fs::metadata(a)?;
    let bm = fs::metadata(b)?;
    Ok(am.dev() == bm.dev() && am.ino() == bm.ino())
}

/// Windows has no inode number in stable `std`: `MetadataExt::volume_serial_number` and
/// `file_index` are unstable. Read the file IDs with Win32 calls instead, holding both files
/// open while comparing, so that neither path can be replaced in between. Hard links of one
/// file share the volume serial number and the file ID. The 128-bit ID from `FileIdInfo` is
/// compared when both files report it. Only when one does not (for example on FAT or exFAT)
/// are the 32-bit volume serial number and 64-bit file index from `GetFileInformationByHandle`
/// compared instead; ReFS does not guarantee that 64-bit index to be unique.
#[cfg(windows)]
pub(crate) fn same_file(a: &Path, b: &Path) -> std::io::Result<bool> {
    let fa = File::open(a)?;
    let fb = File::open(b)?;
    if let (Some(id_a), Some(id_b)) =
        (win_file_id::volume_and_id(&fa), win_file_id::volume_and_id(&fb))
    {
        return Ok(id_a == id_b);
    }
    Ok(win_file_id::volume_and_index(&fa)? == win_file_id::volume_and_index(&fb)?)
}

#[cfg(windows)]
mod win_file_id {
    use std::ffi::c_void;
    use std::fs::File;
    use std::os::windows::io::AsRawHandle;

    /// `FileIdInfo` in `FILE_INFO_BY_HANDLE_CLASS`.
    const FILE_ID_INFO_CLASS: i32 = 18;

    /// `FILE_ID_INFO`: the 64-bit volume serial number and the 128-bit file ID.
    #[repr(C)]
    struct FileIdInfo {
        volume_serial_number: u64,
        file_id: [u8; 16],
    }

    const _: () = assert!(std::mem::size_of::<FileIdInfo>() == 24);

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetFileInformationByHandle(file: *mut c_void, info: *mut u32) -> i32;
        fn GetFileInformationByHandleEx(
            file: *mut c_void,
            class: i32,
            info: *mut c_void,
            size: u32,
        ) -> i32;
    }

    /// `(VolumeSerialNumber, FileId)` of an open file, or `None` when the file system does not
    /// report `FILE_ID_INFO` or reports an all-zero file ID.
    pub(super) fn volume_and_id(file: &File) -> Option<(u64, [u8; 16])> {
        let mut info = FileIdInfo {
            volume_serial_number: 0,
            file_id: [0; 16],
        };
        // SAFETY: `file` keeps the handle open for the call, and `info` is a writable
        // `FILE_ID_INFO` whose exact size is passed as the buffer size.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle(),
                FILE_ID_INFO_CLASS,
                (&raw mut info).cast::<c_void>(),
                std::mem::size_of::<FileIdInfo>() as u32,
            )
        };
        if ok == 0 || info.file_id == [0; 16] {
            return None;
        }
        Some((info.volume_serial_number, info.file_id))
    }

    /// `(dwVolumeSerialNumber, nFileIndexHigh:nFileIndexLow)` of an open file.
    pub(super) fn volume_and_index(file: &File) -> std::io::Result<(u32, u64)> {
        // `BY_HANDLE_FILE_INFORMATION` is 13 DWORDs: the volume serial number is the eighth,
        // `nFileIndexHigh` and `nFileIndexLow` are the last two.
        let mut info = [0u32; 13];
        // SAFETY: `file` keeps the handle open for the call, and `info` is a writable, 4-byte
        // aligned buffer of the size of `BY_HANDLE_FILE_INFORMATION`.
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), info.as_mut_ptr()) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok((info[7], (u64::from(info[11]) << 32) | u64::from(info[12])))
    }
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn same_file(_a: &Path, _b: &Path) -> std::io::Result<bool> {
    Ok(false)
}

/// Capture the file list under the store locks. Online callers pin files on
/// the source volume so the final destination may be on a separate mount.
pub(crate) fn capture_backup(src: &Path, dst: &Path, online: bool) -> Result<BackupSnapshot> {
    if !src.is_dir() {
        return Err(DbError::NotFound(format!(
            "backup source directory '{}' does not exist",
            src.display()
        )));
    }
    let src_canon = fs::canonicalize(src)?;
    let dst_canon = resolve_canonical_best_effort(dst)?;

    // Safety #1: Refuse if `backup_dir` is equal to OR an ancestor/parent of `src_dir`!
    if src_canon == dst_canon || src_canon.starts_with(&dst_canon) {
        return Err(DbError::InvalidArgument(format!(
            "refusing unsafe backup: destination '{}' is equal to or an ancestor of source '{}'",
            dst.display(),
            src.display()
        )));
    }

    // Never replace files referenced by an existing manifest, even during a failed run.
    if dst.exists() {
        if !dst.is_dir() {
            return Err(DbError::InvalidArgument(format!(
                "backup destination '{}' exists and is not a directory",
                dst.display()
            )));
        }
        if dir_has_any_entries(dst)? {
            return Err(backup_destination_in_use(dst));
        }
    }
    fs::create_dir_all(dst)?;
    let pending = PendingManifest::reserve(dst)?;

    let skip_root = fs::canonicalize(dst).ok().or_else(|| Some(dst.to_path_buf()));
    let mut files = Vec::new();
    collect_files_recursive(src, src, skip_root.as_deref(), &mut files)?;
    // Read under the same store locks as the listing. Retired and unpublished
    // segment files can vanish at any moment, and must not be captured anyway.
    let live = LiveFiles::read(src);
    let mut sources: BTreeMap<_, _> = BTreeMap::new();
    for rel in files {
        if should_skip_backup_rel(&rel)
            || live.retired(&rel)
            || is_plaintext_kms_key_file(src, &rel)?
        {
            continue;
        }
        let source = src.join(&rel);
        sources.insert(rel, source);
    }
    let archived_tapes = capture_tapes(&src_canon, &mut sources)?;
    let tape_files: HashSet<_> = archived_tapes.values().filter_map(JsonValue::as_str).collect();
    let staging_name = use_short_backup_staging_name().then(|| loop {
        let candidate = format!(
            ".copy-{}.restore.tmp",
            crate::model::ids::SpanId::new_random().to_hex()
        );
        if !sources.keys().any(|rel| {
            rel.rsplit('/')
                .next()
                .is_some_and(|f| f.eq_ignore_ascii_case(&candidate))
        }) {
            break candidate;
        }
    });

    #[cfg(test)]
    VANISH_AFTER_LISTING.with_borrow_mut(|rels| {
        for rel in rels.drain(..) {
            let _ = fs::remove_file(src.join(rel));
        }
    });
    #[cfg(test)]
    if let Some(hook) = AFTER_LISTING_HOOK.with_borrow_mut(Option::take) {
        hook();
    }
    let pins = if online {
        let root = src.join(format!(".backup-pins-{}.tmp", crate::model::ids::SpanId::new_random().to_hex()));
        fs::create_dir(&root)?;
        Some(BackupPins(root))
    } else {
        None
    };
    let mut captured = Vec::with_capacity(sources.len());
    for (rel, source) in sources {
        let (source, len) = if online && (is_tape(&source) || tape_files.contains(rel.as_str())) {
            let file = File::open(&source).map_err(|e| with_capture_path(e.into(), &source))?;
            let len = file
                .metadata()
                .map_err(|e| with_capture_path(e.into(), &source))?
                .len();
            (CapturedSource::Tape(file), len)
        } else {
            let len = source
                .metadata()
                .map_err(|e| with_capture_path(e.into(), &source))?
                .len();
            let path = if let Some(pins) = &pins {
                let pin = pins.0.join(captured.len().to_string());
                pin_file(&source, &pin, len).map_err(|e| with_capture_path(e, &source))?;
                pin
            } else {
                source
            };
            (CapturedSource::Path(path), len)
        };
        captured.push(CapturedFile { rel, source, len });
        #[cfg(test)]
        {
            let mut hook = AFTER_CAPTURE_FILE_HOOK.with_borrow_mut(Option::take);
            if let Some(f) = hook.as_mut() {
                if let Some(entry) = captured.last() {
                    f(&entry.rel);
                }
                AFTER_CAPTURE_FILE_HOOK.with_borrow_mut(|slot| {
                    if slot.is_none() {
                        *slot = hook;
                    }
                });
            }
        }
    }
    Ok(BackupSnapshot {
        dst: dst.to_path_buf(),
        pending,
        files: captured,
        archived_tapes,
        staging_name,
        _pins: pins,
    })
}

#[cfg(test)]
thread_local! {
    /// Runs once on the copying thread after the first file is published under the
    /// destination and before `BACKUP_MANIFEST.json` exists ( checks 1-4 and 6).
    static COPY_PAUSE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
#[path = "backup_online_copy_tests.rs"]
mod online_copy_tests;

impl BackupSnapshot {
    /// Stream and sync independent copies before publishing the manifest.
    /// No engine, custom-table, or materialized-view guard is needed here.
    pub(crate) fn copy(self) -> Result<BackupReport> {
        let dst = &self.dst;
        let mut manifest_entries = Vec::with_capacity(self.files.len());
        let mut total_bytes = 0u64;
        for file in self.files {
            let rel = &file.rel;
            let dst_file = dst.join(rel);
            if let Some(p) = dst_file.parent() {
                fs::create_dir_all(p)?;
            }
            let tmp = temp_restore_path(&dst_file, self.staging_name.as_deref());
            if tmp == dst_file
                || self.staging_name.as_deref().is_some_and(|staging| {
                    dst_file
                        .file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.eq_ignore_ascii_case(staging))
                })
            {
                return Err(DbError::Corruption(format!(
                    "backup entry '{rel}' collides with staging file '{}'",
                    tmp.display()
                )));
            }
            let reader = match file.source {
                CapturedSource::Path(path) => File::open(path)?,
                CapturedSource::Tape(file) => file,
            }
            .take(file.len);
            let (file_bytes, hash) = match stream_reader_and_hash_new(reader, &tmp)? {
                pair if pair.0 == file.len => pair,
                _ => {
                    let _ = fs::remove_file(&tmp);
                    return Err(DbError::Storage(format!("backup input '{rel}' was truncated")));
                }
            };
            if let Err(err) = fs::rename(&tmp, &dst_file) {
                let _ = fs::remove_file(&tmp);
                return Err(err.into());
            }
            total_bytes += file_bytes;
            #[cfg(test)]
            if let Some(pause) = COPY_PAUSE.take() {
                pause();
            }

            let mut em = BTreeMap::new();
            em.insert("path".into(), JsonValue::String(rel.clone()));
            em.insert("size".into(), JsonValue::Int(file_bytes as i64));
            em.insert("blake3".into(), JsonValue::String(hash));
            manifest_entries.push(JsonValue::Object(em));
        }

        // Sync nested directory entries before the manifest makes them discoverable.
        sync_directory_tree(dst)?;

        let created_ns = now_unix_nanos();
        let files_copied = manifest_entries.len();
        let mut manifest = BTreeMap::new();
        manifest.insert("format".into(), JsonValue::String("trajectdb_backup_v1".into()));
        manifest.insert("created_ns".into(), JsonValue::Int(created_ns as i64));
        manifest.insert("files_count".into(), JsonValue::Int(files_copied as i64));
        manifest.insert("total_bytes".into(), JsonValue::Int(total_bytes as i64));
        manifest.insert("files".into(), JsonValue::Array(manifest_entries));

        if !self.archived_tapes.is_empty() {
            manifest.insert("archived_tapes".into(), JsonValue::Object(self.archived_tapes));
        }
        self.pending.publish(dst, JsonValue::Object(manifest))?;

        Ok(BackupReport {
            backup_dir: dst.to_string_lossy().into_owned(),
            files_copied,
            total_bytes,
            created_ns,
        })
    }

}

/// Format a clear absolute-path error when `BACKUP_MANIFEST.json` is missing.
fn missing_backup_manifest_error(dir: &Path) -> DbError {
    let abs_dir = if dir.is_absolute() {
        dir.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(dir))
            .unwrap_or_else(|_| dir.to_path_buf())
    };
    let abs_manifest = abs_dir.join("BACKUP_MANIFEST.json");
    DbError::NotFound(format!(
        "BACKUP_MANIFEST.json missing at '{}' (checked directory '{}'; note: online 'trajectdb backup --url' writes inside the server's <data_dir>/backups/<name> directory, not your current working directory — pass the backup_dir printed by 'backup --url')",
        abs_manifest.display(),
        abs_dir.display()
    ))
}

/// Verify every file in `backup_dir` matches its BLAKE3-256 digest and byte size in
/// `BACKUP_MANIFEST.json` using bounded 64 KiB streaming I/O.
pub fn verify_backup(backup_dir: impl AsRef<Path>) -> Result<BackupReport> {
    let dir = backup_dir.as_ref();
    let mpath = dir.join("BACKUP_MANIFEST.json");
    if !mpath.exists() {
        return Err(missing_backup_manifest_error(dir));
    }
    let txt = fs::read_to_string(&mpath)?;
    let v = json::parse(&txt)?;
    verify_manifest(dir, &v).map(|(report, _)| report)
}

// Retain the verified relocation decisions. Staging must not infer paths again.
fn verify_manifest(dir: &Path, v: &JsonValue) -> Result<(BackupReport, BTreeMap<String, String>)> {
    let files = v
        .get("files")
        .and_then(|x| x.as_array())
        .ok_or_else(|| DbError::Corruption("BACKUP_MANIFEST.json missing files array".into()))?;
    if let Some(expected_count) = v.get("files_count").and_then(|x| x.as_u64())
        && expected_count as usize != files.len()
    {
        return Err(DbError::Corruption(format!(
            "BACKUP_MANIFEST.json files_count mismatch: declared {expected_count}, entries {}",
            files.len()
        )));
    }

    let mut seen = HashSet::with_capacity(files.len());
    let mut total_bytes = 0u64;
    for entry in files {
        let rel = entry
            .get("path")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Corruption("backup entry missing path".into()))?;
        validate_safe_rel_path(rel)?;
        if !seen.insert(rel.to_string()) {
            return Err(DbError::Corruption(format!(
                "duplicate backup entry path '{rel}'"
            )));
        }
        let expected_hash = entry
            .get("blake3")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Corruption("backup entry missing blake3".into()))?;
        let full = dir.join(rel);
        let (actual_size, actual_hash) = stream_blake3_file(&full)
            .map_err(|_| DbError::Corruption(format!("missing backed up file '{rel}'")))?;
        if let Some(expected_size) = entry.get("size").and_then(|x| x.as_u64())
            && actual_size != expected_size
        {
            return Err(DbError::Corruption(format!(
                "size mismatch in backup file '{rel}': expected {expected_size}, got {actual_size}"
            )));
        }
        if actual_hash != expected_hash {
            return Err(DbError::Corruption(format!(
                "BLAKE3 mismatch in backup file '{rel}': expected {expected_hash}, got {actual_hash}"
            )));
        }
        total_bytes += actual_size;
    }

    let mut tapes = BTreeMap::new();
    if seen.contains("TIER_MANIFEST.json") {
        visit_archive_tapes(dir, |raw| {
            if !tapes.contains_key(raw) {
                tapes.insert(raw.to_owned(), backup_tape_entry(v, raw, &seen)?);
            }
            Ok(None)
        })?;
    }

    let report = BackupReport {
        backup_dir: dir.to_string_lossy().into_owned(),
        files_copied: files.len(),
        total_bytes,
        created_ns: v.get("created_ns").and_then(|x| x.as_u64()).unwrap_or(0),
    };
    Ok((report, tapes))
}

// The transaction stays on the target filesystem. Its directory name is the durable
// phase record. Every phase transition is an atomic rename followed by a target fsync.
const RESTORE_PREPARE: &str = ".trajectdb_restore_prepare_v1";
const RESTORE_MOVE: &str = ".trajectdb_restore_move_v1";
const RESTORE_INSTALL: &str = ".trajectdb_restore_install_v1";
const RESTORE_CLEANUP: &str = ".trajectdb_restore_cleanup_v1";
const RESTORE_TAG: &[u8] = b"trajectdb_restore_v1\n";

#[cfg(test)]
std::thread_local! {
    static INTERRUPT_RESTORE: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
}

/// Legacy sibling swaps recorded no target identity. Never guess which old directory
/// belongs to a missing database or automatically remove the operator's remaining copy.
pub(crate) fn guard_legacy_restore(dst: &Path) -> Result<()> {
    if dst.try_exists()? {
        return Ok(());
    }
    let parent = dst
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if !parent.try_exists()? {
        return Ok(());
    }
    for entry in fs::read_dir(parent)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(tag) = name
            .to_str()
            .and_then(|n| n.strip_prefix(".trajectdb_restore_old_"))
        else {
            continue;
        };
        if let Some((pid, ns)) = tag.split_once('_')
            && is_decimal::<u32>(pid)
            && is_decimal::<u64>(ns)
            && entry.file_type()?.is_dir()
            && fs::symlink_metadata(parent.join(format!(".trajectdb_restore_staging_{tag}")))
                .is_ok_and(|m| m.is_dir())
        {
            return Err(DbError::Storage(format!(
                "missing data directory '{}' with interrupted legacy restore at '{}'. Recover the intended directory before opening",
                dst.display(),
                entry.path().display()
            )));
        }
    }
    Ok(())
}

/// A directory left next to a data directory by the sibling-swap restore of older releases.
/// Its name records no target, so TrajectDB never removes it on its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyRestoreSibling {
    /// Path of the sibling directory.
    pub path: PathBuf,
    /// `old` (the directory a restore was replacing) or `staging` (the restored copy).
    pub kind: &'static str,
    /// Total size of the regular files under the directory. Symbolic links are not followed.
    pub bytes: u64,
}

fn is_decimal<T: std::str::FromStr>(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && s.parse::<T>().is_ok()
}

/// `Some("old")` or `Some("staging")` when `name` is
/// `.trajectdb_restore_(old|staging)_<pid>_<ns>` with decimal `<pid>` and `<ns>`.
fn legacy_restore_kind(name: &str) -> Option<&'static str> {
    [
        (".trajectdb_restore_old_", "old"),
        (".trajectdb_restore_staging_", "staging"),
    ]
    .into_iter()
    .find_map(|(prefix, kind)| {
        let (pid, ns) = name.strip_prefix(prefix)?.split_once('_')?;
        (is_decimal::<u32>(pid) && is_decimal::<u64>(ns)).then_some(kind)
    })
}

/// Sum the sizes of the regular files under `dir` without following symbolic links.
/// Unreadable entries are skipped.
fn legacy_tree_bytes(dir: &Path) -> u64 {
    let mut total = 0u64;
    let mut pending = vec![dir.to_path_buf()];
    while let Some(next) = pending.pop() {
        let Ok(entries) = fs::read_dir(&next) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if file_type.is_dir() {
                pending.push(entry.path());
            } else if file_type.is_file()
                && let Ok(meta) = entry.metadata()
            {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

fn parent_or_current(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

/// List the legacy restore directories next to `dst`, sorted by path. This is best effort:
/// an unreadable parent directory gives an empty list, symbolic links are skipped, and `dst`
/// itself is never listed.
pub fn legacy_restore_siblings(dst: &Path) -> Vec<LegacyRestoreSibling> {
    let mut out: Vec<LegacyRestoreSibling> = legacy_restore_sibling_dirs(dst)
        .into_iter()
        .map(|(path, kind)| {
            let bytes = legacy_tree_bytes(&path);
            LegacyRestoreSibling { path, kind, bytes }
        })
        .collect();
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

/// The number of directories [`legacy_restore_siblings`] lists, without measuring their sizes.
pub fn legacy_restore_sibling_count(dst: &Path) -> usize {
    legacy_restore_sibling_dirs(dst).len()
}

fn legacy_restore_sibling_dirs(dst: &Path) -> Vec<(PathBuf, &'static str)> {
    let Ok(entries) = fs::read_dir(parent_or_current(dst)) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        if Some(name.as_os_str()) == dst.file_name() {
            continue;
        }
        let Some(kind) = name.to_str().and_then(legacy_restore_kind) else {
            continue;
        };
        if !entry.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        out.push((entry.path(), kind));
    }
    out
}

fn quote_cli_path(path: &Path) -> String {
    quote_cli_text(&path.display().to_string(), cfg!(windows))
}

/// Quote `text` as one argument for the platform's shell.
///
/// Unix: POSIX single quotes; a backslash is quoted because the shell reads it as an escape.
/// Windows: cmd.exe does not treat single quotes as quoting, so the argument is wrapped in
/// double quotes. Windows file names cannot contain `"`; trailing backslashes are doubled so
/// the closing quote is not read as escaped. `~` stays bare because short names such as
/// `RUNNER~1` contain it, except as the first character.
fn quote_cli_text(text: &str, windows: bool) -> String {
    let bare = !text.is_empty()
        && !(windows && text.starts_with('~'))
        && text.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'/' | b'.' | b'_' | b'-' | b':')
                || (windows && matches!(b, b'\\' | b'~'))
        });
    if bare {
        text.to_string()
    } else if windows {
        let trailing = text.len() - text.trim_end_matches('\\').len();
        format!("\"{text}{}\"", "\\".repeat(trailing))
    } else {
        format!("'{}'", text.replace('\'', "'\\''"))
    }
}

/// The operator command that removes one legacy restore directory next to `data_dir`.
pub fn legacy_restore_discard_command(data_dir: &Path, sibling: &Path) -> String {
    format!(
        "trajectdb restore --data-dir {} --discard-legacy {}",
        quote_cli_path(data_dir),
        quote_cli_path(sibling)
    )
}

/// Print one warning per legacy restore directory next to `dst`, with its size and the
/// command that removes it. Never fails and never removes anything.
pub fn warn_legacy_restore_siblings(dst: &Path) {
    for sibling in legacy_restore_siblings(dst) {
        eprintln!(
            "[trajectdb] WARN: legacy restore directory '{}' ({}, {} bytes) is kept next to '{}'. It may hold the only copy of a database. Verify it, then remove it with: {}",
            sibling.path.display(),
            sibling.kind,
            sibling.bytes,
            dst.display(),
            legacy_restore_discard_command(dst, &sibling.path)
        );
    }
}

/// Open `<dir>/.trajectdb.lock` with no sharing and keep it open. A data-directory lock on
/// Windows has no cross-process `flock`, but a running server keeps its lock file open for its
/// whole life, and an open with no sharing fails while any other handle to the file is open.
/// While the returned handle is open, a server starting on `dir` cannot open its lock file.
#[cfg(windows)]
fn hold_lock_file_unshared(dir: &Path) -> std::io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .share_mode(0)
        .open(dir.join(DATA_DIR_LOCK_FILE))
}

/// Remove one legacy restore directory on explicit operator request.
///
/// Refuses unless `sibling` is a directory, not a symbolic link, named
/// `.trajectdb_restore_(old|staging)_<pid>_<ns>`; sits in the parent directory of `data_dir`
/// (as given, or after resolving symbolic links) and is neither `data_dir` itself nor a
/// directory that contains the resolved `data_dir`; `data_dir`
/// exists, so the sibling is not the copy that would replace a missing data directory; and no
/// process holds the sibling's data-directory lock (on Windows: no other process has the
/// sibling's lock file open). On Unix the parent directory is synced after the removal.
pub fn discard_legacy_restore_sibling(
    data_dir: &Path,
    sibling: &Path,
) -> Result<LegacyRestoreSibling> {
    let refuse = |why: &str| {
        DbError::InvalidArgument(format!(
            "refusing to discard '{}': {why}",
            sibling.display()
        ))
    };
    let name = sibling
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| refuse("the path has no file name"))?;
    let kind = legacy_restore_kind(name).ok_or_else(|| {
        refuse("the name is not .trajectdb_restore_old_<pid>_<ns> or .trajectdb_restore_staging_<pid>_<ns>")
    })?;
    let meta = fs::symlink_metadata(sibling)
        .map_err(|e| refuse(&format!("cannot read the directory: {e}")))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(refuse("it is not a directory (symbolic links are refused)"));
    }
    // A data directory given as a symbolic link to a directory counts as existing.
    if !fs::metadata(data_dir).is_ok_and(|m| m.is_dir()) {
        return Err(refuse(&format!(
            "data directory '{}' does not exist. Recover the intended data directory first",
            data_dir.display()
        )));
    }
    let data_canon = fs::canonicalize(data_dir)?;
    let parent_canon = fs::canonicalize(parent_or_current(sibling))?;
    let sibling_canon = parent_canon.join(name);
    if sibling_canon == data_canon {
        return Err(refuse("it is the data directory"));
    }
    // A data directory reached through a symbolic link can resolve to a path inside the
    // sibling. The lock probe below only sees the sibling's own lock, not that of a server
    // running in the nested directory.
    if data_canon.starts_with(&sibling_canon) {
        return Err(refuse("it contains the data directory"));
    }
    // "Next to" covers both the parent of the data directory as given, which is where the
    // listing in `doctor` and the startup warning looks, and the parent of its resolved path.
    let next_to_given = fs::canonicalize(parent_or_current(data_dir))
        .is_ok_and(|p| p == parent_canon);
    if !next_to_given && data_canon.parent() != Some(parent_canon.as_path()) {
        return Err(refuse(&format!(
            "it is not next to data directory '{}'",
            data_dir.display()
        )));
    }
    // An older binary still serving from this directory holds its lock. Hold the lock while
    // the contents are removed, then remove the lock file and the directory itself. The probe
    // creates the lock file when the directory has none.
    #[cfg(not(windows))]
    let lock = DataDirLock::acquire_existing_dir(&sibling_canon)
        .map_err(|e| refuse(&format!("its lock is held: {e}")))?;
    #[cfg(windows)]
    let lock = hold_lock_file_unshared(&sibling_canon)
        .map_err(|e| refuse(&format!("its lock is held: {e}")))?;
    let bytes = legacy_tree_bytes(&sibling_canon);
    let entries = fs::read_dir(&sibling_canon)?.collect::<std::io::Result<Vec<_>>>()?;
    for entry in entries {
        if entry.file_name() == DATA_DIR_LOCK_FILE {
            continue;
        }
        if entry.file_type()?.is_dir() {
            fs::remove_dir_all(entry.path())?;
        } else {
            fs::remove_file(entry.path())?;
        }
    }
    drop(lock);
    match fs::remove_file(sibling_canon.join(DATA_DIR_LOCK_FILE)) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    fs::remove_dir(&sibling_canon)?;
    // Make the removal durable. A no-op on Windows; see `kernel_io::sync_dir`.
    crate::storage::kernel_io::sync_dir(&parent_canon)?;
    Ok(LegacyRestoreSibling {
        path: sibling_canon,
        kind,
        bytes,
    })
}

fn restore_phase(dst: &Path) -> Result<Option<&'static str>> {
    let mut found = None;
    for phase in [
        RESTORE_PREPARE,
        RESTORE_MOVE,
        RESTORE_INSTALL,
        RESTORE_CLEANUP,
    ] {
        let path = dst.join(phase);
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };
        if found.is_some() || !meta.is_dir() {
            return Err(DbError::Corruption(format!(
                "invalid restore state at {}",
                path.display()
            )));
        }
        found = Some(phase);
    }
    Ok(found)
}

fn advance_restore(dst: &Path, current: &str, next: &str) -> Result<()> {
    fs::rename(dst.join(current), dst.join(next))?;
    crate::storage::kernel_io::sync_dir(dst)?;
    Ok(())
}

fn symlink_meta_optional(path: &Path) -> Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(meta) => Ok(Some(meta)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

// Keep the identifying record until the private trees are gone, including
// during a second crash in cleanup. Never recursively remove an unknown directory.
fn cleanup_restore_work(work: &Path) -> Result<()> {
    let intent = work.join("intent");
    let old_meta = symlink_meta_optional(&work.join("old"))?;
    let new_meta = symlink_meta_optional(&work.join("new"))?;
    let has_state = old_meta.is_some() || new_meta.is_some();
    if has_state {
        let Some(intent_meta) = symlink_meta_optional(&intent)? else {
            return Err(DbError::Corruption(
                "unknown restore working directory".into(),
            ));
        };
        if !intent_meta.is_file() || fs::read(&intent)? != RESTORE_TAG {
            return Err(DbError::Corruption(
                "unknown restore working directory".into(),
            ));
        }
        for (name, meta) in [("old", old_meta), ("new", new_meta)] {
            let Some(meta) = meta else {
                continue;
            };
            if !meta.is_dir() {
                return Err(DbError::Corruption(
                    "unexpected entry in restore working directory".into(),
                ));
            }
            fs::remove_dir_all(work.join(name))?;
        }
        crate::storage::kernel_io::sync_dir(work)?;
    }
    if let Some(intent_meta) = symlink_meta_optional(&intent)? {
        if !intent_meta.is_file() {
            return Err(DbError::Corruption("unrecognized restore intent".into()));
        }
        let bytes = fs::read(&intent)?;
        if !RESTORE_TAG.starts_with(&bytes) {
            return Err(DbError::Corruption("unrecognized restore intent".into()));
        }
        fs::remove_file(intent)?;
    }
    fs::remove_dir(work)?;
    Ok(())
}

/// Resume an interrupted restore under the existing on-disk lock. A read-only open
/// cannot finish the transaction and must not query a partially replaced directory.
pub(crate) fn recover_restore(dst: &Path, lock: Option<&DataDirLock>) -> Result<()> {
    let Some(mut phase) = restore_phase(dst)? else {
        return Ok(());
    };
    if lock.is_none() {
        return Err(DbError::Storage(format!(
            "restore in progress at '{}'. Open writable to finish recovery",
            dst.display()
        )));
    }
    if phase == RESTORE_PREPARE || phase == RESTORE_CLEANUP {
        // Before commit, only private copies exist. After install, only retired
        // files remain. Neither directory contains the authoritative data.
        let work = dst.join(phase);
        cleanup_restore_work(&work)?;
        crate::storage::kernel_io::sync_dir(dst)?;
        return Ok(());
    }

    let work = dst.join(phase);
    if fs::read(work.join("intent"))? != RESTORE_TAG
        || !fs::symlink_metadata(work.join("old"))?.is_dir()
        || !fs::symlink_metadata(work.join("new"))?.is_dir()
    {
        return Err(DbError::Corruption("incomplete restore intent".into()));
    }

    if phase == RESTORE_MOVE {
        let old = work.join("old");
        // Snapshot names before mutation. Removing directory entries while iterating
        // can miss names on some filesystems.
        let entries = fs::read_dir(dst)?.collect::<std::io::Result<Vec<_>>>()?;
        for entry in entries {
            let name = entry.file_name();
            if name == DATA_DIR_LOCK_FILE || name == RESTORE_MOVE || name == "lost+found" {
                continue;
            }
            fs::rename(entry.path(), old.join(&name))?;
            #[cfg(test)]
            if INTERRUPT_RESTORE.get() == Some(RESTORE_MOVE) {
                INTERRUPT_RESTORE.set(None);
                return Err(DbError::Storage(
                    "interrupted while retiring previous files".into(),
                ));
            }
        }
        crate::storage::kernel_io::sync_dir(&old)?;
        crate::storage::kernel_io::sync_dir(dst)?;
        advance_restore(dst, RESTORE_MOVE, RESTORE_INSTALL)?;
        phase = RESTORE_INSTALL;
    }

    let new = dst.join(phase).join("new");
    let entries = fs::read_dir(&new)?.collect::<std::io::Result<Vec<_>>>()?;
    for entry in entries {
        let name = entry.file_name();
        if name == DATA_DIR_LOCK_FILE || name == phase || name == "lost+found" {
            return Err(DbError::Corruption(
                "reserved path in staged restore".into(),
            ));
        }
        fs::rename(entry.path(), dst.join(name))?;
        #[cfg(test)]
        if INTERRUPT_RESTORE.get() == Some(RESTORE_INSTALL) {
            INTERRUPT_RESTORE.set(None);
            return Err(DbError::Storage(
                "interrupted while installing restored files".into(),
            ));
        }
    }
    crate::storage::kernel_io::sync_dir(&new)?;
    crate::storage::kernel_io::sync_dir(dst)?;
    advance_restore(dst, RESTORE_INSTALL, RESTORE_CLEANUP)?;
    #[cfg(test)]
    if INTERRUPT_RESTORE.get() == Some(RESTORE_CLEANUP) {
        INTERRUPT_RESTORE.set(None);
        return Err(DbError::Storage(
            "interrupted while cleaning up retired files".into(),
        ));
    }
    cleanup_restore_work(&dst.join(RESTORE_CLEANUP))?;
    crate::storage::kernel_io::sync_dir(dst)?;
    Ok(())
}

/// Restore a verified snapshot without renaming the target directory or its lock.
/// After validating disjoint paths and acquiring the exclusive data-directory lock,
/// stage and sync the complete verified file tree under the target. Once the durable
/// move intent is published, retries and writable engine opens finish the installation.
/// Until then, an interrupted operation leaves the previous data in place.
pub fn restore_backup(
    backup_dir: impl AsRef<Path>,
    target_dir: impl AsRef<Path>,
) -> Result<BackupReport> {
    restore_backup_with_marker(backup_dir.as_ref(), target_dir.as_ref(), None)
}

/// [`restore_backup`] that, when `marker` is set, also writes an empty file at that relative
/// path into the staged tree before it is synced, so the marker is installed together with
/// the restored files and no open can see them without it.
pub(crate) fn restore_backup_with_marker(
    src: &Path,
    dst: &Path,
    marker: Option<&str>,
) -> Result<BackupReport> {
    let src_canon = fs::canonicalize(src)?;
    let dst_canon = resolve_canonical_best_effort(dst)?;
    if src_canon.starts_with(&dst_canon) || dst_canon.starts_with(&src_canon) {
        return Err(DbError::InvalidArgument(format!(
            "refusing unsafe restore: target '{}' overlaps backup '{}'",
            dst.display(),
            src.display()
        )));
    }
    if dst.exists() {
        if !dst.is_dir() {
            return Err(DbError::InvalidArgument(format!(
                "restore target '{}' exists and is not a directory",
                dst.display()
            )));
        }
        if !looks_like_trajectdb_data_dir(dst) {
            for entry in fs::read_dir(dst)? {
                let entry = entry?;
                if entry.file_name() != "lost+found" || !entry.file_type()?.is_dir() {
                    return Err(DbError::InvalidArgument(format!(
                        "refusing to restore into unrelated non-empty directory '{}'",
                        dst.display()
                    )));
                }
            }
        }
    }
    warn_legacy_restore_siblings(dst);
    let lock = DataDirLock::acquire(dst)?;
    recover_restore(dst, Some(&lock))?;
    let staging = dst.join(RESTORE_PREPARE);
    fs::create_dir(&staging)?;
    let prepare = (|| -> Result<BackupReport> {
        let mut intent = File::create(staging.join("intent"))?;
        intent.write_all(RESTORE_TAG)?;
        intent.sync_all()?;
        fs::create_dir(staging.join("old"))?;
        let new = staging.join("new");
        fs::create_dir(&new)?;
        // Verify the backup before retiring any old file, then re-check every
        // staged copy to detect a source change during the copy.
        let manifest_path = src.join("BACKUP_MANIFEST.json");
        if !manifest_path.try_exists()? {
            return Err(missing_backup_manifest_error(src));
        }
        let txt = fs::read_to_string(&manifest_path)?;
        let manifest = json::parse(&txt)?;
        let (report, tapes) = verify_manifest(src, &manifest)?;
        let files = manifest
            .get("files")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| DbError::Corruption("backup manifest missing files".into()))?;
        for entry in files {
            let rel = entry
                .get("path")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| DbError::Corruption("backup entry missing path".into()))?;
            validate_safe_rel_path(rel)?;
            let top = rel.split('/').next().unwrap_or_default();
            if matches!(
                top,
                DATA_DIR_LOCK_FILE
                    | RESTORE_PREPARE
                    | RESTORE_MOVE
                    | RESTORE_INSTALL
                    | RESTORE_CLEANUP
                    | "lost+found"
            ) {
                return Err(DbError::Corruption(format!(
                    "reserved restore entry '{rel}'"
                )));
            }
            let staged = new.join(rel);
            if let Some(parent) = staged.parent() {
                fs::create_dir_all(parent)?;
            }
            let (size, hash) = stream_copy_and_hash(&src.join(rel), &staged)?;
            if entry.get("blake3").and_then(JsonValue::as_str) != Some(&hash)
                || entry
                    .get("size")
                    .and_then(JsonValue::as_u64)
                    .is_some_and(|n| n != size)
            {
                return Err(DbError::Corruption(format!(
                    "backup changed while staging '{rel}'"
                )));
            }
        }
        // Relocate only after verifying each staged file against the original
        // manifest. The durable install phase must never see source paths.
        visit_archive_tapes(&new, |raw| {
            let rel = tapes.get(raw).ok_or_else(|| {
                DbError::Corruption(format!("unverified archived tape '{raw}'"))
            })?;
            Ok(Some(dst_canon.join(rel).to_string_lossy().into_owned()))
        })?;
        if let Some(rel) = marker {
            let path = new.join(rel);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            File::create(path)?.sync_all()?;
        }
        sync_directory_tree(&staging)?;
        Ok(report)
    })();
    let report = match prepare {
        Ok(report) => report,
        Err(error) => {
            let _ = cleanup_restore_work(&staging);
            let _ = crate::storage::kernel_io::sync_dir(dst);
            return Err(error);
        }
    };
    #[cfg(test)]
    if INTERRUPT_RESTORE.get() == Some(RESTORE_PREPARE) {
        INTERRUPT_RESTORE.set(None);
        return Err(DbError::Storage(
            "interrupted before committing staged restore".into(),
        ));
    }
    advance_restore(dst, RESTORE_PREPARE, RESTORE_MOVE)?;
    recover_restore(dst, Some(&lock))?;
    Ok(report)
}

fn collect_files_recursive(
    root: &Path,
    cur: &Path,
    skip_dir: Option<&Path>,
    out: &mut Vec<String>,
) -> Result<()> {
    if !cur.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(cur).map_err(|e| with_capture_path(e.into(), cur))? {
        let entry = entry.map_err(|e| with_capture_path(e.into(), cur))?;
        let p: PathBuf = entry.path();
        // The work directory can include a retired generation with erased
        // payloads or an incomplete replacement. Only chunks/ is published.
        if cur == root && entry.file_name() == ".chunks-repack" {
            continue;
        }
        // VACUUM creates and removes indexes/.vacuum-<id> outside every lock
        // backup holds. Skip it by name: once removed it no longer reports
        // is_dir() and would be listed as a missing file.
        if cur == root.join("indexes")
            && entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.starts_with(".vacuum-"))
        {
            continue;
        }
        if p.is_dir() {
            if p.join("BACKUP_MANIFEST.json").is_file()
                || p.join("BACKUP_MANIFEST.json.tmp").is_file()
                || (cur == root && matches!(
                    p.file_name().and_then(|name| name.to_str()),
                    Some(RESTORE_PREPARE | RESTORE_MOVE | RESTORE_INSTALL | RESTORE_CLEANUP)
                ))
            {
                continue;
            }
            // Only the published indexes belong in a backup. VACUUM builds
            // private replacements in indexes/.vacuum-<id> outside the lock.
            if p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                ((n.starts_with(".eval-merge-")
                    || n.starts_with(".backup-pins-")
                    || n.starts_with(".populate-"))
                    && n.ends_with(".tmp"))
                    || (cur == root.join("indexes") && n.starts_with(".vacuum-"))
            }) {
                continue;
            }
            if let Some(skip) = skip_dir {
                let p_canon = fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
                if p_canon == skip || p == skip {
                    continue;
                }
            }
            collect_files_recursive(root, &p, skip_dir, out)?;
        } else if let Ok(rel) = p.strip_prefix(root) {
            out.push(rel.to_string_lossy().replace('\\', "/"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ids::SpanId;

    #[cfg(unix)]
    #[test]
    fn forked_child_drop_keeps_the_data_dir_lock_of_its_parent() {
        let dir = std::env::temp_dir()
            .join(format!("tdb_lock_owner_{}", SpanId::new_random().to_hex()));
        let mut lock = DataDirLock::acquire(&dir).unwrap();
        // The descriptor copy stands for the parent, and the changed pid for the child.
        let parent = lock.lock_file.try_clone().unwrap();
        lock.owner_pid = lock.owner_pid.wrapping_add(1);
        drop(lock);
        let other = File::open(dir.join(DATA_DIR_LOCK_FILE)).unwrap();
        assert!(try_flock_exclusive(&other).is_err());
        drop(parent);
        try_flock_exclusive(&other).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn fork_child_rebases_data_dir_registry_after_mutex_held_at_fork() {
        use std::os::raw::c_void;

        unsafe extern "C" {
            fn fork() -> i32;
            fn pipe(fds: *mut i32) -> i32;
            fn read(fd: i32, buf: *mut c_void, count: usize) -> isize;
            fn write(fd: i32, buf: *const c_void, count: usize) -> isize;
            fn close(fd: i32) -> i32;
            fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
            fn _exit(code: i32) -> !;
        }

        let dir = std::env::temp_dir().join(format!(
            "tdb_data_dir_lock_pid_registry_{}",
            std::process::id()
        ));
        let lock = DataDirLock::acquire(&dir).expect("parent lock");
        let registry_guard = active_data_dir_locks().paths.lock().expect("registry lock");
        let mut child_ready = [0i32; 2];
        let mut parent_released = [0i32; 2];
        // SAFETY: `pipe` receives a valid pointer to two writable file descriptors.
        assert_eq!(unsafe { pipe(child_ready.as_mut_ptr()) }, 0);
        // SAFETY: `pipe` receives a valid pointer to two writable file descriptors.
        assert_eq!(unsafe { pipe(parent_released.as_mut_ptr()) }, 0);

        // SAFETY: the child only exercises the PID-aware lock drop and exits via _exit.
        let pid = unsafe { fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            // SAFETY: these descriptors were returned by `pipe` in this child.
            unsafe {
                close(child_ready[0]);
                close(parent_released[1]);
            }
            drop(lock);
            let ready = [1u8];
            // SAFETY: the one-byte buffer is valid and the descriptor is the pipe write end.
            assert_eq!(unsafe { write(child_ready[1], ready.as_ptr().cast(), 1) }, 1);
            let mut release = [0u8; 1];
            // SAFETY: the one-byte buffer is valid and the descriptor is the pipe read end.
            assert_eq!(unsafe { read(parent_released[0], release.as_mut_ptr().cast(), 1) }, 1);
            let reopened = DataDirLock::acquire(&dir).is_ok();
            let result = [u8::from(reopened)];
            // SAFETY: the result buffer is valid, and `_exit` terminates this fork child.
            unsafe {
                write(child_ready[1], result.as_ptr().cast(), 1);
                _exit(if reopened { 0 } else { 1 });
            }
        }

        // SAFETY: these descriptors were returned by `pipe` in the parent.
        unsafe {
            close(child_ready[1]);
            close(parent_released[0]);
        }
        let mut ready = [0u8; 1];
        // SAFETY: the one-byte buffer is valid and the descriptor is the pipe read end.
        assert_eq!(unsafe { read(child_ready[0], ready.as_mut_ptr().cast(), 1) }, 1);
        drop(registry_guard);
        drop(lock);
        let release = [1u8];
        // SAFETY: the one-byte buffer is valid and the descriptor is the pipe write end.
        assert_eq!(unsafe { write(parent_released[1], release.as_ptr().cast(), 1) }, 1);
        let mut result = [0u8; 1];
        // SAFETY: the one-byte buffer is valid and the descriptor is the pipe read end.
        assert_eq!(unsafe { read(child_ready[0], result.as_mut_ptr().cast(), 1) }, 1);
        assert_eq!(result[0], 1, "child could not reopen after registry rebase");
        let mut status = -1;
        // SAFETY: `status` is writable and `pid` is the child returned by `fork`.
        assert_eq!(unsafe { waitpid(pid, &mut status, 0) }, pid);
        assert_eq!(status, 0, "child exited unsuccessfully");
        // SAFETY: these descriptors were returned by `pipe` and remain open here.
        unsafe {
            close(child_ready[0]);
            close(parent_released[1]);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    /// The printed discard command quotes paths for the shell of the platform it runs on.
    #[test]
    fn discard_command_paths_are_quoted_for_the_platform_shell() {
        // Unix: POSIX single quotes around anything outside the plain set.
        let legacy = "/d/.trajectdb_restore_old_1_1";
        assert_eq!(quote_cli_text(legacy, false), legacy);
        assert_eq!(quote_cli_text("/d/my db", false), "'/d/my db'");
        assert_eq!(quote_cli_text("/d/it's", false), "'/d/it'\\''s'");
        assert_eq!(quote_cli_text("/d/RUNNER~1", false), "'/d/RUNNER~1'");
        assert_eq!(quote_cli_text("/d/a\\b", false), "'/d/a\\b'");
        assert_eq!(quote_cli_text("", false), "''");
        // Windows: short names with `~` stay bare; anything else gets double quotes, which
        // cmd.exe reads as quoting and single quotes are not.
        let short = r"C:\Users\RUNNER~1\AppData\Local\Temp\x\.trajectdb_restore_old_1_1";
        assert_eq!(quote_cli_text(short, true), short);
        assert_eq!(
            quote_cli_text(r"C:\Program Files\db", true),
            r#""C:\Program Files\db""#
        );
        assert_eq!(quote_cli_text(r"C:\it's\db", true), r#""C:\it's\db""#);
        // A trailing backslash is doubled so it does not escape the closing quote.
        assert_eq!(quote_cli_text(r"C:\my data\", true), r#""C:\my data\\""#);
        assert_eq!(quote_cli_text("~db", true), "\"~db\"");
        assert_eq!(quote_cli_text("", true), "\"\"");
        // The command uses the form for the platform it was built for.
        let path = Path::new("/d/my db");
        assert_eq!(
            legacy_restore_discard_command(Path::new("/d/db"), path),
            format!(
                "trajectdb restore --data-dir /d/db --discard-legacy {}",
                quote_cli_text("/d/my db", cfg!(windows))
            )
        );
    }

    /// A second lock on the same directory in this process is refused with the in-process
    /// message (on Windows the second open fails with `ERROR_SHARING_VIOLATION` first), the PID
    /// line stays readable while the lock is held, and dropping the lock releases it.
    #[test]
    fn data_dir_lock_refuses_a_second_holder_and_keeps_the_pid_readable() {
        let dir = std::env::temp_dir().join(format!("tdb-dirlock-{}", SpanId::new_random().to_hex()));
        let lock = DataDirLock::acquire(&dir).unwrap();
        let err = DataDirLock::acquire(&dir).unwrap_err();
        assert!(
            err.to_string().contains("already locked by an active TrajectDB handle in this process"),
            "{err}"
        );
        let pid_line = fs::read_to_string(dir.join(DATA_DIR_LOCK_FILE)).unwrap();
        assert_eq!(pid_line.trim(), format!("pid={}", std::process::id()));
        // The open handle is the cross-process lock: no other handle may open it for writing.
        #[cfg(windows)]
        {
            let second = OpenOptions::new().write(true).open(dir.join(DATA_DIR_LOCK_FILE));
            assert_eq!(
                second.unwrap_err().raw_os_error(),
                Some(ERROR_SHARING_VIOLATION)
            );
        }
        drop(lock);
        let again = DataDirLock::acquire(&dir).unwrap();
        drop(again);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn tra244_resume_partial_restore_at_open_or_retry() {
        use crate::{DbConfig, Span, TraceId, TrajectDb};
        for stop in [RESTORE_MOVE, RESTORE_INSTALL] {
            for retry in [false, true] {
                let root =
                    std::env::temp_dir().join(format!("tra244-{}", SpanId::new_random().to_hex()));
                let data = root.join("db");
                let backup = root.join("backup");
                let db = TrajectDb::open_path(&data).unwrap();
                let trace_id = TraceId::new_random();
                let span = || Span {
                    trace_id,
                    span_id: SpanId::new_random(),
                    ..Span::default()
                };
                db.ingest_spans(vec![span(), span()]).unwrap();
                db.query("CREATE TABLE t (id Int64) ENGINE = MergeTree ORDER BY id")
                    .unwrap();
                db.query("INSERT INTO t VALUES (42)").unwrap();
                db.backup_to(&backup).unwrap();
                db.ingest_spans(vec![span()]).unwrap();
                db.query("INSERT INTO t VALUES (99)").unwrap();
                db.flush().unwrap();
                drop(db);
                fs::write(data.join("old_only"), "stale").unwrap();

                INTERRUPT_RESTORE.set(Some(stop));
                let error = restore_backup(&backup, &data).unwrap_err();
                assert!(error.to_string().contains("interrupted"), "{error}");
                assert!(data.is_dir());
                assert!(data.join(stop).is_dir());
                assert!(TrajectDb::open(DbConfig::new(&data).with_read_only(true)).is_err());
                if retry {
                    restore_backup(&backup, &data).unwrap();
                }
                let db = TrajectDb::open_path(&data).unwrap();
                assert_eq!(db.get_trace_spans(&trace_id).unwrap().len(), 2);
                let result = db.query("SELECT count(), sum(id) FROM t").unwrap();
                assert_eq!(result.rows[0][0].as_u64(), Some(1));
                assert_eq!(result.rows[0][1].as_u64(), Some(42));
                assert!(restore_phase(&data).unwrap().is_none());
                assert!(!data.join("old_only").exists());
                drop(db);
                fs::remove_dir_all(root).unwrap();
            }
        }
    }

    #[test]
    fn interrupted_restore_prepare_cleans_staging_without_touching_live_data() {
        use crate::{DbConfig, Span, TraceId, TrajectDb};
        for retry in [false, true] {
            let root = std::env::temp_dir()
                .join(format!("tdb-restore-prep-{}", SpanId::new_random().to_hex()));
            let data = root.join("db");
            let backup = root.join("backup");
            let db = TrajectDb::open_path(&data).unwrap();
            let trace_id = TraceId::new_random();
            let span = || Span {
                trace_id,
                span_id: SpanId::new_random(),
                ..Span::default()
            };
            db.ingest_spans(vec![span(), span()]).unwrap();
            db.query("CREATE TABLE t (id Int64) ENGINE = MergeTree ORDER BY id")
                .unwrap();
            db.query("INSERT INTO t VALUES (42)").unwrap();
            db.backup_to(&backup).unwrap();
            db.ingest_spans(vec![span()]).unwrap();
            db.query("INSERT INTO t VALUES (99)").unwrap();
            db.flush().unwrap();
            drop(db);

            INTERRUPT_RESTORE.set(Some(RESTORE_PREPARE));
            let error = restore_backup(&backup, &data).unwrap_err();
            assert!(error.to_string().contains("interrupted"), "{error}");
            assert!(data.join(RESTORE_PREPARE).is_dir());
            assert!(TrajectDb::open(DbConfig::new(&data).with_read_only(true)).is_err());

            if retry {
                restore_backup(&backup, &data).unwrap();
                let db = TrajectDb::open_path(&data).unwrap();
                assert_eq!(db.get_trace_spans(&trace_id).unwrap().len(), 2);
                let result = db.query("SELECT count(), sum(id) FROM t").unwrap();
                assert_eq!(result.rows[0][0].as_u64(), Some(1));
                assert_eq!(result.rows[0][1].as_u64(), Some(42));
                assert!(restore_phase(&data).unwrap().is_none());
                drop(db);
            } else {
                // Opening writable must discard uncommitted staging while leaving all live data intact.
                let db = TrajectDb::open_path(&data).unwrap();
                assert_eq!(db.get_trace_spans(&trace_id).unwrap().len(), 3);
                let result = db.query("SELECT count(), sum(id) FROM t").unwrap();
                assert_eq!(result.rows[0][0].as_u64(), Some(2));
                assert_eq!(result.rows[0][1].as_u64(), Some(141));
                assert!(restore_phase(&data).unwrap().is_none());
                assert!(!data.join(RESTORE_PREPARE).exists());
                drop(db);
            }
            fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn interrupted_restore_cleanup_removes_retired_tree_without_touching_restored_data() {
        use crate::{DbConfig, Span, TraceId, TrajectDb};
        let root = std::env::temp_dir().join(format!(
            "tdb-restore-cleanup-{}",
            SpanId::new_random().to_hex()
        ));
        let data = root.join("db");
        let backup = root.join("backup");
        let db = TrajectDb::open_path(&data).unwrap();
        let trace_id = TraceId::new_random();
        let span = || Span {
            trace_id,
            span_id: SpanId::new_random(),
            ..Span::default()
        };
        db.ingest_spans(vec![span(), span()]).unwrap();
        db.backup_to(&backup).unwrap();
        db.ingest_spans(vec![span()]).unwrap();
        db.flush().unwrap();
        drop(db);

        INTERRUPT_RESTORE.set(Some(RESTORE_CLEANUP));
        let error = restore_backup(&backup, &data).unwrap_err();
        assert!(error.to_string().contains("interrupted"), "{error}");
        assert!(data.join(RESTORE_CLEANUP).is_dir());
        assert!(TrajectDb::open(DbConfig::new(&data).with_read_only(true)).is_err());

        let db = TrajectDb::open_path(&data).unwrap();
        assert_eq!(db.get_trace_spans(&trace_id).unwrap().len(), 2);
        assert!(restore_phase(&data).unwrap().is_none());
        assert!(!data.join(RESTORE_CLEANUP).exists());
        drop(db);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn retry_restore_recognizes_orphaned_staging_without_lock_file() {
        let root = std::env::temp_dir().join(format!(
            "tdb-restore-orphan-{}",
            SpanId::new_random().to_hex()
        ));
        let src = root.join("src");
        let bkp = root.join("bkp");
        let dst = root.join("dst");
        fs::create_dir_all(src.join("segments")).unwrap();
        fs::write(src.join("segments/seg_1.tseg"), b"payload").unwrap();
        fs::write(src.join("MANIFEST"), b"flushed_lsn=1\n").unwrap();
        create_backup(&src, &bkp).unwrap();

        // Simulate a target directory containing only an orphaned prepare dir (partial intent, no lock file).
        let orphaned = dst.join(RESTORE_PREPARE);
        fs::create_dir_all(&orphaned).unwrap();
        fs::write(orphaned.join("intent"), b"trajectdb_").unwrap();

        let report = restore_backup(&bkp, &dst).unwrap();
        assert_eq!(report.files_copied, 2);
        assert!(restore_phase(&dst).unwrap().is_none());
        assert_eq!(fs::read(dst.join("segments/seg_1.tseg")).unwrap(), b"payload");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn guard_legacy_restore_rejects_non_decimal_and_symlink_staging() {
        let root = std::env::temp_dir().join(format!(
            "tdb-legacy-guard-{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&root).unwrap();
        let target = root.join("db");

        // Non-decimal signed prefix must not trigger the legacy restore guard.
        let signed_old = root.join(".trajectdb_restore_old_+1_2");
        let signed_stage = root.join(".trajectdb_restore_staging_+1_2");
        fs::create_dir(&signed_old).unwrap();
        fs::create_dir(&signed_stage).unwrap();
        guard_legacy_restore(&target).unwrap();
        fs::remove_dir(&signed_old).unwrap();
        fs::remove_dir(&signed_stage).unwrap();

        // Symlinked staging sibling must not trigger the legacy restore guard.
        #[cfg(unix)]
        {
            let real_dir = root.join("elsewhere");
            fs::create_dir(&real_dir).unwrap();
            let old = root.join(".trajectdb_restore_old_11_22");
            let stage_link = root.join(".trajectdb_restore_staging_11_22");
            fs::create_dir(&old).unwrap();
            std::os::unix::fs::symlink(&real_dir, &stage_link).unwrap();
            guard_legacy_restore(&target).unwrap();
            fs::remove_file(&stage_link).unwrap();
            fs::remove_dir(&old).unwrap();
            fs::remove_dir(&real_dir).unwrap();
        }

        // Genuine legacy directory pair must block opening the missing target.
        let old = root.join(".trajectdb_restore_old_11_22");
        let stage = root.join(".trajectdb_restore_staging_11_22");
        fs::create_dir(&old).unwrap();
        fs::create_dir(&stage).unwrap();
        let err = guard_legacy_restore(&target).unwrap_err();
        assert!(err.to_string().contains(".trajectdb_restore_old_11_22"), "{err}");

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn tra246_manifest_failure_preserves_prior_verified_backup() {
        let root = std::env::temp_dir().join(format!("tra246-{}", SpanId::new_random().to_hex()));
        let src = root.join("db");
        let old = root.join("b1");
        let new = root.join("b2");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("MANIFEST"), b"v1").unwrap();
        let first = create_backup(&src, &old).unwrap();
        fs::write(src.join("MANIFEST"), b"version 2").unwrap();
        FAIL_BACKUP_MANIFEST.set(true);
        assert!(create_backup(&src, &old).is_err());
        assert!(create_backup(&src, &new).is_err());
        assert!(!new.join("BACKUP_MANIFEST.json.tmp").exists());
        assert!(verify_backup(&new).is_err());
        assert_eq!(verify_backup(&old).unwrap().created_ns, first.created_ns);
        assert_eq!(fs::read(old.join("MANIFEST")).unwrap(), b"v1");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn tra246_concurrent_writers_cannot_share_a_destination() {
        let root = std::env::temp_dir().join(format!("tra246-{}", SpanId::new_random().to_hex()));
        let src = root.join("db");
        let dst = root.join("backup");
        fs::create_dir_all(&src).unwrap();
        fs::create_dir(&dst).unwrap();
        fs::write(src.join("MANIFEST"), b"test").unwrap();
        let pending = PendingManifest::reserve(&dst).unwrap();
        assert!(create_backup(&src, &dst).is_err());
        assert!(!dst.join("MANIFEST").exists());
        drop(pending);
        create_backup(&src, &dst).unwrap();
        assert!(PendingManifest::reserve(&dst).is_err());
        verify_backup(&dst).unwrap();
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn stale_online_backup_pins_are_removed_on_open_sweep() {
        let root = std::env::temp_dir().join(format!(
            "tra-backup-pins-sweep-{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&root).unwrap();
        let stale = root.join(".backup-pins-0123456789abcdef.tmp");
        fs::create_dir(&stale).unwrap();
        fs::write(stale.join("0"), b"retired-key-copy").unwrap();
        let malformed = root.join(".backup-pins-not-a-token.tmp");
        fs::create_dir(&malformed).unwrap();
        let file = root.join(".backup-pins-fedcba9876543210.tmp");
        fs::write(&file, b"leave non-directory entries alone").unwrap();

        assert_eq!(sweep_stale_backup_pins(&root).unwrap(), 1);
        assert!(!stale.exists());
        assert!(malformed.exists());
        assert!(file.exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn backup_pin_does_not_copy_over_a_published_hard_link() {
        let root = std::env::temp_dir().join(format!(
            "tra-backup-pin-link-{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&root).unwrap();
        let source = root.join("source.tseg");
        let pin = root.join("pin");
        fs::write(&source, b"immutable snapshot bytes").unwrap();
        let len = fs::metadata(&source).unwrap().len();
        fs::hard_link(&source, &pin).unwrap();
        pin_file(&source, &pin, len).unwrap();
        assert_eq!(fs::read(&source).unwrap(), b"immutable snapshot bytes");
        assert_eq!(fs::read(&pin).unwrap(), b"immutable snapshot bytes");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn stale_online_backup_pin_sweep_reports_missing_root() {
        let root = std::env::temp_dir().join(format!(
            "tra-backup-pins-missing-{}",
            SpanId::new_random().to_hex()
        ));
        assert!(sweep_stale_backup_pins(&root).is_err());
    }

    #[test]
    fn online_pin_never_overwrites_an_existing_destination() {
        let root = std::env::temp_dir().join(format!(
            "tra-backup-pin-collision-{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&root).unwrap();
        let source = root.join("source.tseg");
        let pin = root.join("pin.tseg");
        fs::write(&source, b"source bytes").unwrap();
        fs::write(&pin, b"existing destination").unwrap();
        let err = pin_file(&source, &pin, fs::metadata(&source).unwrap().len()).unwrap_err();
        assert!(format!("{err}").contains("File exists") || format!("{err}").contains("already exists"));
        assert_eq!(fs::read(&pin).unwrap(), b"existing destination");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn online_pin_forced_link_failure_copies_atomically_and_never_overwrites() {
        let root = std::env::temp_dir().join(format!(
            "tra-backup-pin-fallback-{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&root).unwrap();
        let source = root.join("source.tseg");
        let fresh_pin = root.join("fresh.tseg");
        let existing_pin = root.join("existing.tseg");
        fs::write(&source, b"immutable payload bytes").unwrap();
        fs::write(&existing_pin, b"existing destination").unwrap();
        let len = fs::metadata(&source).unwrap().len();

        // Simulate filesystems (e.g. exFAT/vfat) returning PermissionDenied on hard_link.
        FORCE_HARD_LINK_ERROR.set(Some(std::io::ErrorKind::PermissionDenied));
        pin_file(&source, &fresh_pin, len).unwrap();
        assert_eq!(fs::read(&fresh_pin).unwrap(), b"immutable payload bytes");

        // Even under non-AlreadyExists link error, O_CREAT|O_EXCL refuses to overwrite existing pin.
        // Check the error kind, not the OS text: Windows reports this as "The file exists."
        // (os error 80), Unix as "File exists" (EEXIST).
        let err = pin_file(&source, &existing_pin, len).unwrap_err();
        FORCE_HARD_LINK_ERROR.set(None);
        assert!(
            matches!(&err, DbError::Io(e) if e.kind() == std::io::ErrorKind::AlreadyExists),
            "unexpected error: {err}"
        );
        assert_eq!(fs::read(&existing_pin).unwrap(), b"existing destination");

        // Append-only file (.jsonl) captures exact recorded prefix even if source grows.
        let audit = root.join("siem_audit.jsonl");
        let audit_pin = root.join("audit_pin.jsonl");
        fs::write(&audit, b"{\"seq\":1}\n{\"seq\":2}\n").unwrap();
        FORCE_HARD_LINK_ERROR.set(Some(std::io::ErrorKind::PermissionDenied));
        pin_file(&audit, &audit_pin, 10).unwrap();
        FORCE_HARD_LINK_ERROR.set(None);
        assert_eq!(fs::read(&audit_pin).unwrap(), b"{\"seq\":1}\n");

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn test_backup_verify_tamper_and_restore() {
        let base = std::env::temp_dir().join(format!(
            "trajectdb_bkp_test_{}",
            SpanId::new_random().to_hex()
        ));
        let src = base.join("src");
        let bkp = base.join("bkp");
        let dst = base.join("dst");
        fs::create_dir_all(src.join("segments")).unwrap();
        fs::write(src.join("segments/seg_1.tseg"), b"segment_payload_bytes").unwrap();
        fs::write(src.join("MANIFEST"), b"flushed_lsn=42\n").unwrap();

        let rep = create_backup(&src, &bkp).unwrap();
        assert_eq!(rep.files_copied, 2);

        let r_rest = restore_backup(&bkp, &dst).unwrap();
        assert_eq!(r_rest.files_copied, 2);
        assert_eq!(
            fs::read(dst.join("segments/seg_1.tseg")).unwrap(),
            b"segment_payload_bytes"
        );

        // Tamper 1 byte in backup -> restore MUST reject!
        fs::write(bkp.join("MANIFEST"), b"flushed_lsn=99\n").unwrap();
        assert!(restore_backup(&bkp, &dst).is_err());

        let _ = fs::remove_dir_all(&base);
    }

    // Concurrent compaction and VACUUM unlink retired inputs, abandoned merge
    // outputs, retired SSTs and index staging without a lock backup holds. Online
    // capture takes exactly the catalog-live files, including each live
    // segment's `.tdv` deletion vector, and still fails if a live file vanishes.
    #[test]
    fn online_capture_takes_only_catalog_live_segment_files() {
        let root = std::env::temp_dir().join(format!("tra424-{}", SpanId::new_random().to_hex()));
        let src = root.join("db");
        let write = |rel: &str, bytes: &[u8]| {
            let path = src.join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, bytes).unwrap();
        };
        write(
            "segments/MANIFEST",
            b"flushed_lsn=9\nnext_seg=5\nseg=seg_00000001.tseg\ncold_seg=seg_00000003.tseg|cold/seg_00000003.tseg|9\n",
        );
        write(
            "eval_lsm/LSM_MANIFEST",
            b"next_id=10\nsst=1|0|L0_00000001.tsst\nremote_sst=2|1|L1_00000002.tsst|eval/L1_00000002.tsst|9\n",
        );
        let live = [
            "eval_lsm/L0_00000001.tsst",
            "eval_lsm/L1_00000002.tsst",
            "eval_lsm/LSM_MANIFEST",
            "indexes/fulltext.tidx",
            "segments/MANIFEST",
            "segments/seg_00000001.tidx",
            "segments/seg_00000001.tseg",
            "segments/seg_00000001.tseg.tdv",
            "segments/seg_00000003.tseg",
            "segments/tape_purges.ledger",
        ];
        let retired = [
            "eval_lsm/L1_00000009.tsst",
            "indexes/.vacuum-0123abcd/fulltext.tidx",
            "segments/seg_00000002.tidx",
            "segments/seg_00000002.tseg",
            "segments/seg_00000002.tseg.tdv",
            "segments/seg_00000004.tseg",
        ];
        for rel in live.iter().chain(&retired) {
            if !rel.ends_with("MANIFEST") {
                write(rel, rel.as_bytes());
            }
        }

        let backup = root.join("b1");
        capture_backup(&src, &backup, true).unwrap().copy().unwrap();
        let mut captured = Vec::new();
        collect_files_recursive(&backup, &backup, None, &mut captured).unwrap();
        captured.retain(|rel| rel != "BACKUP_MANIFEST.json");
        captured.sort();
        assert_eq!(captured, live);
        verify_backup(&backup).unwrap();

        // A live deletion vector that disappears is an error, never a silent skip.
        VANISH_AFTER_LISTING.with_borrow_mut(|rels| rels.push("segments/seg_00000001.tseg.tdv".into()));
        let failed = root.join("b2");
        let err = capture_backup(&src, &failed, true)
            .err()
            .expect("a vanished live file must fail the capture");
        assert!(
            matches!(&err, DbError::Io(e) if e.kind() == std::io::ErrorKind::NotFound),
            "{err}"
        );
        assert!(!failed.join("BACKUP_MANIFEST.json").exists());

        // Retired files vanishing between listing and pinning cannot fail a backup.
        write("segments/seg_00000001.tseg.tdv", b"restored");
        VANISH_AFTER_LISTING.with_borrow_mut(|rels| {
            rels.extend(retired.iter().map(|rel| rel.to_string()));
        });
        capture_backup(&src, &root.join("b3"), true).unwrap().copy().unwrap();

        // Without a recognizable manifest nothing is excluded on a guess.
        fs::remove_file(src.join("segments/MANIFEST")).unwrap();
        write("segments/seg_00000004.tseg", b"unlisted");
        let unfiltered = root.join("b4");
        capture_backup(&src, &unfiltered, false).unwrap().copy().unwrap();
        assert!(unfiltered.join("segments/seg_00000004.tseg").exists());
        assert!(should_skip_backup_rel("indexes/.vacuum-0123abcd"));
        fs::remove_dir_all(root).unwrap();
    }

    // A merge build or background flush writes `<final>.tmp.<pid>.<seq>` (the `.tidx`
    // and `.tdv` sidecar writers, the index watermark) outside every lock backup
    // holds, then renames it onto `<final>`. LiveFiles does not recognize those names
    // as segment-family files, so capture used to list one and fail with a bare
    // NotFound once the rename won. A vanished live file still fails, by name.
    #[test]
    fn online_capture_skips_atomic_write_staging_and_names_a_vanished_live_file() {
        let root = std::env::temp_dir().join(format!("tra424-stage-{}", SpanId::new_random().to_hex()));
        let src = root.join("db");
        let write = |rel: &str, bytes: &[u8]| {
            let path = src.join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, bytes).unwrap();
        };
        write("segments/MANIFEST", b"flushed_lsn=9\nnext_seg=3\nseg=seg_00000001.tseg\n");
        let live = [
            "indexes/watermark.lsn",
            "segments/MANIFEST",
            "segments/seg_00000001.tidx",
            "segments/seg_00000001.tseg",
            "segments/seg_00000001.tseg.tdv",
        ];
        let staging = [
            "indexes/watermark.lsn.tmp.4242.9",
            "segments/seg_00000001.tseg.tdv.tmp.4242.8",
            "segments/seg_00000002.tidx.tmp.4242.7",
        ];
        for rel in live.iter().chain(&staging) {
            if !rel.ends_with("MANIFEST") {
                write(rel, rel.as_bytes());
            }
        }

        // Every staging file is renamed away between listing and pinning.
        VANISH_AFTER_LISTING.with_borrow_mut(|rels| {
            rels.extend(staging.iter().map(|rel| rel.to_string()));
        });
        let backup = root.join("b1");
        capture_backup(&src, &backup, true).unwrap().copy().unwrap();
        let mut captured = Vec::new();
        collect_files_recursive(&backup, &backup, None, &mut captured).unwrap();
        captured.retain(|rel| rel != "BACKUP_MANIFEST.json");
        captured.sort();
        assert_eq!(captured, live);
        verify_backup(&backup).unwrap();

        // A live sidecar that vanishes fails the capture and the error names it.
        VANISH_AFTER_LISTING.with_borrow_mut(|rels| rels.push("segments/seg_00000001.tidx".into()));
        let failed = root.join("b2");
        let err = capture_backup(&src, &failed, true)
            .err()
            .expect("a vanished live file must fail the capture");
        assert!(
            matches!(&err, DbError::Io(e) if e.kind() == std::io::ErrorKind::NotFound),
            "{err}"
        );
        assert!(err.to_string().contains("seg_00000001.tidx"), "{err}");
        assert!(!failed.join("BACKUP_MANIFEST.json").exists());

        // Only the exact `<name>.tmp.<digits>.<digits>` staging shape is skipped.
        for skipped in [
            "segments/seg_00000002.tidx.tmp.4242.7",
            "indexes/watermark.lsn.tmp.1.0",
            "custom_tables/t/x.ctidx.tmp.77.3",
        ] {
            assert!(should_skip_backup_rel(skipped), "{skipped}");
        }
        for kept in [
            "segments/seg_00000002.tidx",
            "custom_tables/t/a.tmp.b",
            "custom_tables/t/x.tmp.12",
            "custom_tables/t/.tmp.1.2",
            "custom_tables/t/x.tmp.1.2.wal",
        ] {
            assert!(!should_skip_backup_rel(kept), "{kept}");
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn test_materialized_view_decode_owner_role_header() {
        let big_rows: Vec<Vec<JsonValue>> = (0..256)
            .map(|i| {
                vec![
                    JsonValue::Int(i),
                    JsonValue::String(r#"{"owner_role":"decoy_in_row"}"#.into()),
                ]
            })
            .collect();
        let owned = MaterializedView {
            name: "mv_owned".into(),
            query_sql: r#"SELECT 1, "owner_role":"decoy_in_sql""#.into(),
            columns: vec!["id".into(), "payload".into()],
            rows: big_rows.clone(),
            created_ns: 100,
            last_refreshed_ns: 200,
            owner_role: Some("Role_Alpha".into()),
        };
        let owned_bytes = owned.encode_bin();
        assert_eq!(
            MaterializedView::decode_owner_role_header(&owned_bytes).unwrap(),
            Some("role_alpha".into())
        );

        let unowned = MaterializedView {
            owner_role: None,
            ..owned
        };
        let unowned_bytes = unowned.encode_bin();
        assert_eq!(
            MaterializedView::decode_owner_role_header(&unowned_bytes).unwrap(),
            None
        );

        // Non-canonical JSON with `owner_role` placed after `rows` still decodes accurately.
        let non_canonical = br#"{"name":"mv_nc","rows":[[1,"{"owner_role":"nested"}"]],"owner_role":"Late_Owner"}"#;
        assert_eq!(
            MaterializedView::decode_owner_role_header(non_canonical).unwrap(),
            Some("late_owner".into())
        );
    }

    /// A view decoded without its rows keeps every other field and the stored row count, and
    /// never looks at the rows unless the text is not in the layout `encode_bin` writes.
    #[test]
    fn view_decoded_without_rows_keeps_the_header_and_the_row_count() {
        let view = MaterializedView {
            name: "v".into(),
            query_sql: r#"SELECT ',"rows":[1]' AS "rows""#.into(),
            columns: vec!["rows".into(), r#"x,"rows":"#.into()],
            rows: vec![vec![JsonValue::String(r#"],"rows":["#.into()), JsonValue::Int(1)]; 5],
            created_ns: 100,
            last_refreshed_ns: 200,
            owner_role: Some("team".into()),
        };
        let mut data = view.encode_bin();
        let check = |data: &[u8]| {
            let (got, row_count) = MaterializedView::decode_without_rows(data).unwrap();
            assert!(got.rows.is_empty());
            assert_eq!(row_count, 5);
            assert_eq!(
                (got.name, got.query_sql, got.columns, got.owner_role),
                (
                    view.name.clone(),
                    view.query_sql.clone(),
                    view.columns.clone(),
                    view.owner_role.clone()
                )
            );
            assert_eq!((got.created_ns, got.last_refreshed_ns), (100, 200));
        };
        check(&data);
        // Cut inside the rows: a full decode fails, the header does not need them.
        data.truncate(data.len() - 10);
        assert!(MaterializedView::decode_bin(&data).is_err());
        check(&data);

        for other in [
            br#"{"rows":[[1],[2]],"name":"v","query_sql":"SELECT 1"}"#.as_slice(),
            br#"{"name":"v","query_sql":"SELECT 1","rows":[[1],[2]]}"#.as_slice(),
        ] {
            let (got, row_count) = MaterializedView::decode_without_rows(other).unwrap();
            assert_eq!((got.name.as_str(), got.rows.len(), row_count), ("v", 0, 2));
        }
    }

    #[test]
    fn backup_staging_name_respects_apply_level_and_guards_collisions() {
        use crate::cluster::apply_level::{ApplyLevelScope, LEVEL_BACKUP_STAGING_NAME};

        assert_eq!(LEVEL_BACKUP_STAGING_NAME, 3);
        let sample = Path::new("exports/file.csv");
        assert_eq!(
            temp_restore_path(sample, Some(".copy-0123456789abcdef.restore.tmp")),
            Path::new("exports/.copy-0123456789abcdef.restore.tmp")
        );
        assert_eq!(
            temp_restore_path(sample, None),
            Path::new("exports/file.csv.restore.tmp")
        );
        assert!(should_skip_backup_rel("exports/.copy-0123456789abcdef.restore.tmp"));

        let root = std::env::temp_dir().join(format!(
            "backup-staging-guard-{}",
            SpanId::new_random().to_hex()
        ));
        let src_dir = root.join("src");
        fs::create_dir_all(&src_dir).unwrap();
        let src_file = src_dir.join("payload.bin");
        fs::write(&src_file, b"important").unwrap();

        // Capture below LEVEL_BACKUP_STAGING_NAME keeps the legacy `<file>.restore.tmp` rule.
        {
            let _l2 = ApplyLevelScope::enter(LEVEL_BACKUP_STAGING_NAME - 1);
            let snap_l2 = capture_backup(&src_dir, &root.join("cap-l2"), false).unwrap();
            assert!(snap_l2.staging_name.is_none());
        }
        // Capture at LEVEL_BACKUP_STAGING_NAME (and direct calls) uses `.copy-<16 hex>.restore.tmp`.
        for scoped in [false, true] {
            let _guard = scoped.then(|| ApplyLevelScope::enter(LEVEL_BACKUP_STAGING_NAME));
            let dst = root.join(format!("cap-l3-{scoped}"));
            let snap = capture_backup(&src_dir, &dst, false).unwrap();
            let name = snap.staging_name.as_deref().expect("random staging name");
            let token = name
                .strip_prefix(".copy-")
                .and_then(|s| s.strip_suffix(".restore.tmp"))
                .expect("expected .copy-<16 hex>.restore.tmp shape");
            assert_eq!(token.len(), 16, "{name}");
            assert!(token.bytes().all(|b| b.is_ascii_hexdigit()), "{name}");
        }

        // Direct BackupSnapshot::copy rejects any entry whose basename matches staging_name.
        let staging = ".copy-0123456789abcdef.restore.tmp";
        for colliding in [
            format!("backups/{staging}"),
            format!("backups/{}", staging.to_ascii_uppercase()),
        ] {
            let dst = root.join(format!("dst-{}", SpanId::new_random().to_hex()));
            fs::create_dir_all(&dst).unwrap();
            let pending = PendingManifest::reserve(&dst).unwrap();
            let snapshot = BackupSnapshot {
                dst: dst.clone(),
                pending,
                files: vec![CapturedFile {
                    rel: colliding,
                    source: CapturedSource::Path(src_file.clone()),
                    len: 9,
                }],
                archived_tapes: BTreeMap::new(),
                staging_name: Some(staging.to_string()),
                _pins: None,
            };
            let err = snapshot.copy().unwrap_err();
            assert!(matches!(err, DbError::Corruption(_)), "{err}");
            assert!(!dst.join("BACKUP_MANIFEST.json").exists());
            assert!(!dst.join("BACKUP_MANIFEST.json.tmp").exists());
        }

        // Atomic create_new staging never overwrites or removes a pre-existing file.
        let existing = root.join(staging);
        fs::write(&existing, b"keep-me").unwrap();
        let err = stream_reader_and_hash_new(std::io::Cursor::new(b"overwrite"), &existing)
            .unwrap_err();
        assert!(
            matches!(&err, DbError::Io(e) if e.kind() == std::io::ErrorKind::AlreadyExists),
            "{err}"
        );
        assert_eq!(fs::read(&existing).unwrap(), b"keep-me");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn backup_target_complete_and_clear_interrupted_backup_cases() {
        let root = std::env::temp_dir().join(format!(
            "tdb-backup-target-clear-{}",
            crate::model::ids::SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&root).unwrap();

        // 1. Missing directory -> Some(false), clear is Ok no-op.
        let missing = root.join("missing");
        assert_eq!(backup_target_complete(&missing), Some(false));
        clear_interrupted_backup(&missing).unwrap();

        // 2. Empty directory -> Some(false), clear is Ok no-op.
        let empty = root.join("empty");
        fs::create_dir_all(&empty).unwrap();
        assert_eq!(backup_target_complete(&empty), Some(false));
        clear_interrupted_backup(&empty).unwrap();
        assert!(empty.is_dir());

        // 3. Complete backup directory (with BACKUP_MANIFEST.json) -> Some(true), clear keeps all.
        let complete = root.join("complete");
        fs::create_dir_all(&complete).unwrap();
        fs::write(complete.join("BACKUP_MANIFEST.json"), b"{}").unwrap();
        fs::write(complete.join("BACKUP_MANIFEST.json.tmp"), b"").unwrap();
        fs::write(complete.join("keep.bin"), b"keep").unwrap();
        assert_eq!(backup_target_complete(&complete), Some(true));
        clear_interrupted_backup(&complete).unwrap();
        assert!(complete.join("BACKUP_MANIFEST.json").is_file());
        assert!(complete.join("keep.bin").is_file());

        // 4. BACKUP_MANIFEST.json as a directory -> None.
        let bad_manifest = root.join("bad_manifest");
        fs::create_dir_all(bad_manifest.join("BACKUP_MANIFEST.json")).unwrap();
        assert_eq!(backup_target_complete(&bad_manifest), None);

        // 5. Regular file at target -> None.
        let regular_file = root.join("not_a_dir");
        fs::write(&regular_file, b"file").unwrap();
        assert_eq!(backup_target_complete(&regular_file), None);

        // 6. Only old.bin (no .tmp) -> None, clear does not delete.
        let only_old = root.join("only_old");
        fs::create_dir_all(&only_old).unwrap();
        fs::write(only_old.join("old.bin"), b"old").unwrap();
        assert_eq!(backup_target_complete(&only_old), None);
        clear_interrupted_backup(&only_old).unwrap();
        assert_eq!(fs::read(only_old.join("old.bin")).unwrap(), b"old");

        // 7. Interrupted backup (.tmp + old.bin + nested subdir) -> None before, cleared to empty.
        let partial = root.join("partial");
        fs::create_dir_all(partial.join("nested")).unwrap();
        fs::write(partial.join("BACKUP_MANIFEST.json.tmp"), b"").unwrap();
        fs::write(partial.join("old.bin"), b"partial").unwrap();
        fs::write(partial.join("nested").join("sub.bin"), b"sub").unwrap();
        assert_eq!(backup_target_complete(&partial), None);
        clear_interrupted_backup(&partial).unwrap();
        assert_eq!(backup_target_complete(&partial), Some(false));
        assert!(!partial.join("old.bin").exists());
        assert!(!partial.join("nested").exists());
        assert!(!partial.join("BACKUP_MANIFEST.json.tmp").exists());

        // 8. Active PendingManifest::reserve holds the lock; clear leaves files untouched.
        let reserved = root.join("reserved");
        fs::create_dir_all(&reserved).unwrap();
        let pending = PendingManifest::reserve(&reserved).unwrap();
        fs::write(reserved.join("in_flight.bin"), b"live").unwrap();
        assert_eq!(backup_target_complete(&reserved), None);
        clear_interrupted_backup(&reserved).unwrap();
        assert!(reserved.join("BACKUP_MANIFEST.json.tmp").is_file());
        assert_eq!(fs::read(reserved.join("in_flight.bin")).unwrap(), b"live");
        drop(pending);
        assert!(!reserved.join("BACKUP_MANIFEST.json.tmp").exists());
        assert!(reserved.join("in_flight.bin").is_file());

        // 9. Partial .tmp plus a nested subdirectory holding BACKUP_MANIFEST.json -> nothing deleted.
        let nested_manifest = root.join("nested_manifest");
        fs::create_dir_all(nested_manifest.join("sub")).unwrap();
        fs::write(nested_manifest.join("BACKUP_MANIFEST.json.tmp"), b"").unwrap();
        fs::write(nested_manifest.join("old.bin"), b"keep-parent").unwrap();
        fs::write(nested_manifest.join("sub").join("BACKUP_MANIFEST.json"), b"{}").unwrap();
        fs::write(nested_manifest.join("sub").join("data.bin"), b"keep-sub").unwrap();
        clear_interrupted_backup(&nested_manifest).unwrap();
        assert!(nested_manifest.join("BACKUP_MANIFEST.json.tmp").is_file());
        assert_eq!(fs::read(nested_manifest.join("old.bin")).unwrap(), b"keep-parent");
        assert!(nested_manifest.join("sub").join("BACKUP_MANIFEST.json").is_file());
        assert_eq!(
            fs::read(nested_manifest.join("sub").join("data.bin")).unwrap(),
            b"keep-sub"
        );

        // 10. Partial .tmp plus a deeper subdirectory holding BACKUP_MANIFEST.json.tmp -> nothing deleted.
        let nested_tmp = root.join("nested_tmp");
        fs::create_dir_all(nested_tmp.join("a").join("b")).unwrap();
        fs::write(nested_tmp.join("BACKUP_MANIFEST.json.tmp"), b"").unwrap();
        fs::write(nested_tmp.join("old.bin"), b"keep-parent-2").unwrap();
        fs::write(
            nested_tmp.join("a").join("b").join("BACKUP_MANIFEST.json.tmp"),
            b"",
        )
        .unwrap();
        clear_interrupted_backup(&nested_tmp).unwrap();
        assert!(nested_tmp.join("BACKUP_MANIFEST.json.tmp").is_file());
        assert_eq!(fs::read(nested_tmp.join("old.bin")).unwrap(), b"keep-parent-2");
        assert!(nested_tmp.join("a").join("b").join("BACKUP_MANIFEST.json.tmp").is_file());

        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt, symlink};
            // Dangling symlink -> None.
            let dangling = root.join("dangling_link");
            symlink(root.join("does_not_exist"), &dangling).unwrap();
            assert_eq!(backup_target_complete(&dangling), None);

            // Unsupported flock errno classification.
            assert!(is_flock_unsupported(&std::io::Error::from(
                std::io::ErrorKind::Unsupported
            )));
            #[cfg(target_os = "linux")]
            for code in [37, 38, 95] {
                assert!(
                    is_flock_unsupported(&std::io::Error::from_raw_os_error(code)),
                    "linux errno {code} should count as unsupported flock"
                );
            }
            assert!(!is_flock_unsupported(&std::io::Error::from(
                std::io::ErrorKind::WouldBlock
            )));
            assert!(!is_flock_unsupported(&std::io::Error::from(
                std::io::ErrorKind::PermissionDenied
            )));

            unsafe extern "C" {
                fn geteuid() -> u32;
            }
            // SAFETY: `geteuid` has no preconditions and cannot fail.
            if unsafe { geteuid() } != 0 {
                // Unreadable dir -> backup_target_complete returns None; clear returns Err.
                let unreadable = root.join("unreadable");
                fs::create_dir_all(&unreadable).unwrap();
                fs::write(unreadable.join("BACKUP_MANIFEST.json.tmp"), b"").unwrap();
                fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();
                assert_eq!(backup_target_complete(&unreadable), None);
                assert!(clear_interrupted_backup(&unreadable).is_err());
                fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o755)).unwrap();

                // Read-only 0555 dir with .tmp + old.bin -> clear returns Err, then 0755 clears.
                let ro = root.join("ro_partial");
                fs::create_dir_all(&ro).unwrap();
                fs::write(ro.join("BACKUP_MANIFEST.json.tmp"), b"").unwrap();
                fs::write(ro.join("old.bin"), b"stuck").unwrap();
                fs::set_permissions(&ro, fs::Permissions::from_mode(0o555)).unwrap();
                assert!(clear_interrupted_backup(&ro).is_err());
                assert!(ro.join("BACKUP_MANIFEST.json.tmp").is_file());
                assert!(ro.join("old.bin").is_file());
                fs::set_permissions(&ro, fs::Permissions::from_mode(0o755)).unwrap();
                clear_interrupted_backup(&ro).unwrap();
                assert_eq!(backup_target_complete(&ro), Some(false));
            }
        }

        fs::remove_dir_all(&root).unwrap();
    }
}
