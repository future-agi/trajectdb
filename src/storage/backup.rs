//! Production Database Operational Primitives:
//! - Hot Consistent Snapshot Backup & BLAKE3-Verified Restore (`BACKUP TO` / `RESTORE FROM`)
//! - Persisted Materialized Views (`CREATE MATERIALIZED VIEW`, `REFRESH`, `DROP`)
//! - ClickHouse `system.query_log` / Postgres `pg_stat_statements` Query Audit Log.

use std::collections::{BTreeMap, HashSet};
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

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

fn active_data_dir_locks() -> &'static Mutex<HashSet<PathBuf>> {
    static LOCKS: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();
    LOCKS.get_or_init(|| Mutex::new(HashSet::new()))
}

/// Exclusive OS-level (`flock(LOCK_EX | LOCK_NB)`) + in-process data-directory lock guard
/// backed by `<data_dir>/.trajectdb.lock`.
///
/// Prevents offline CLI tools (`migrate`, `backup`, `restore`) or duplicate server processes
/// from mutating a live TrajectDB data directory concurrently. Automatically released on
/// `Drop` (and instantaneously released by the OS kernel on `SIGKILL`).
#[derive(Debug)]
pub struct DataDirLock {
    lock_file: File,
    canonical_lock_path: PathBuf,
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
        let mut f = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)?;
        let canon = fs::canonicalize(&lock_path).unwrap_or_else(|_| lock_path.clone());

        // 1. In-process duplicate-open guard (also covers non-Unix platforms).
        {
            let mut held = active_data_dir_locks()
                .lock()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            if held.contains(&canon) {
                return Err(DbError::Storage(format!(
                    "data directory '{}' is already locked by an active TrajectDB handle in this process ({}); use --url against a running server instead of --data-dir",
                    dir.display(),
                    lock_path.display()
                )));
            }
            // 2. OS-level non-blocking exclusive flock across processes.
            #[cfg(unix)]
            {
                use std::os::unix::io::AsRawFd;
                let rc = unsafe { flock(f.as_raw_fd(), LOCK_EX | LOCK_NB) };
                if rc != 0 {
                    let holder_info = fs::read_to_string(&lock_path)
                        .ok()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| "another live process".to_string());
                    return Err(DbError::Storage(format!(
                        "data directory '{}' is locked by {} ({}); stop the server or use --url instead of --data-dir",
                        dir.display(),
                        holder_info,
                        lock_path.display()
                    )));
                }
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
        })
    }
}

impl Drop for DataDirLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let _ = unsafe { flock(self.lock_file.as_raw_fd(), LOCK_UN) };
        }
        if let Ok(mut held) = active_data_dir_locks().lock() {
            held.remove(&self.canonical_lock_path);
        }
    }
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
        let s = std::str::from_utf8(data).map_err(|e| DbError::Codec(e.to_string()))?;
        Self::from_json(&json::parse(s)?)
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
        || rel.ends_with(".tmp")
        || rel.ends_with(".restore.tmp")
        || rel.ends_with(".lock")
        || fname == ".DS_Store"
}

fn validate_safe_rel_path(rel: &str) -> Result<()> {
    if rel.is_empty()
        || rel.contains("..")
        || rel.starts_with('/')
        || rel.starts_with('\\')
        || rel.contains('\0')
    {
        return Err(DbError::Corruption(format!("unsafe backup path '{rel}'")));
    }
    Ok(())
}

fn temp_restore_path(dst_file: &Path) -> PathBuf {
    let mut os: OsString = dst_file.as_os_str().to_os_string();
    os.push(".restore.tmp");
    PathBuf::from(os)
}

fn sync_dir_best_effort(dir: &Path) {
    if let Ok(df) = File::open(dir) {
        let _ = df.sync_all();
    }
}

/// Remove empty subdirectories below `root` (never removing `root` itself).
fn prune_empty_subdirs(root: &Path, cur: &Path) -> Result<()> {
    if !cur.exists() || !cur.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(cur)? {
        let entry = entry?;
        let p = entry.path();
        if p.is_dir() {
            prune_empty_subdirs(root, &p)?;
        }
    }
    if cur != root && fs::read_dir(cur)?.next().is_none() {
        let _ = fs::remove_dir(cur);
    }
    Ok(())
}

/// Resolve a path cleanly even if leaf directories do not exist yet, canonicalizing the deepest
/// existing ancestor so parent/child/equality overlap checks cannot be bypassed via symlinks or `..`.
fn resolve_canonical_best_effort(path: &Path) -> Result<PathBuf> {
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
    let mut reader = File::open(src_file)?;
    let mut writer = File::create(dst_tmp)?;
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

/// Create a BLAKE3-verified consistent snapshot backup of `src_dir` into `backup_dir`,
/// recursively capturing all TrajectDB stores (WAL, `.tseg`/`.tdv`/`.tidx` segments, Merkle
/// `chunks/`, HNSW/fulltext `indexes/`, `eval_lsm/`, `kms/`, `custom_tables/` including all
/// `<table>/*.ctseg`, `manifest.json`, `.snap`, `.wal`, `catalog.json`; `mv_states/` `.bin` &
/// `.wal`; `mv_catalog.json`; `dictionaries/`; `databases.json`; `schema_migrations.json`;
/// and `builtin_schema_extensions.json`) using bounded 64 KiB streaming I/O.
pub fn create_backup(src_dir: impl AsRef<Path>, backup_dir: impl AsRef<Path>) -> Result<BackupReport> {
    let src = src_dir.as_ref();
    let dst = backup_dir.as_ref();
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

    // Safety #2: Refuse if `backup_dir` already exists, is non-empty, AND lacks `BACKUP_MANIFEST.json`
    // so we NEVER sweep unrelated user files!
    let overwriting_existing_backup = if dst.exists() {
        if !dst.is_dir() {
            return Err(DbError::InvalidArgument(format!(
                "backup destination '{}' exists and is not a directory",
                dst.display()
            )));
        }
        let non_empty = dir_has_any_entries(dst)?;
        let has_manifest = dst.join("BACKUP_MANIFEST.json").is_file();
        if non_empty && !has_manifest {
            return Err(DbError::InvalidArgument(format!(
                "refusing to write backup into non-empty directory '{}' without BACKUP_MANIFEST.json",
                dst.display()
            )));
        }
        has_manifest
    } else {
        false
    };

    fs::create_dir_all(dst)?;

    let skip_root = fs::canonicalize(dst).ok().or_else(|| Some(dst.to_path_buf()));
    let mut files = Vec::new();
    collect_files_recursive(src, src, skip_root.as_deref(), &mut files)?;
    files.sort();

    let mut manifest_entries = Vec::with_capacity(files.len());
    let mut written_paths = HashSet::with_capacity(files.len());
    let mut total_bytes = 0u64;

    for rel in &files {
        if should_skip_backup_rel(rel) {
            continue;
        }
        let src_file = src.join(rel);
        let dst_file = dst.join(rel);
        if let Some(p) = dst_file.parent() {
            fs::create_dir_all(p)?;
        }
        let tmp = temp_restore_path(&dst_file);
        let (file_bytes, hash) = match stream_copy_and_hash(&src_file, &tmp) {
            Ok(pair) => pair,
            Err(e) => {
                let _ = fs::remove_file(&tmp);
                return Err(e);
            }
        };
        fs::rename(&tmp, &dst_file)?;
        total_bytes += file_bytes;
        written_paths.insert(rel.clone());

        let mut em = BTreeMap::new();
        em.insert("path".into(), JsonValue::String(rel.clone()));
        em.insert("size".into(), JsonValue::Int(file_bytes as i64));
        em.insert("blake3".into(), JsonValue::String(hash));
        manifest_entries.push(JsonValue::Object(em));
    }

    // Only prune stale backup files when overwriting a previously verified TrajectDB backup dir!
    if overwriting_existing_backup {
        let mut existing_dst = Vec::new();
        collect_files_recursive(dst, dst, None, &mut existing_dst)?;
        for rel in existing_dst {
            if rel == "BACKUP_MANIFEST.json" || rel == "BACKUP_MANIFEST.json.tmp" {
                continue;
            }
            if !written_paths.contains(&rel) {
                let _ = fs::remove_file(dst.join(&rel));
            }
        }
        let _ = prune_empty_subdirs(dst, dst);
    }

    let created_ns = now_unix_nanos();
    let files_copied = manifest_entries.len();
    let mut manifest = BTreeMap::new();
    manifest.insert("format".into(), JsonValue::String("trajectdb_backup_v1".into()));
    manifest.insert("created_ns".into(), JsonValue::Int(created_ns as i64));
    manifest.insert("files_count".into(), JsonValue::Int(files_copied as i64));
    manifest.insert("total_bytes".into(), JsonValue::Int(total_bytes as i64));
    manifest.insert("files".into(), JsonValue::Array(manifest_entries));

    let mpath = dst.join("BACKUP_MANIFEST.json");
    let mtmp = dst.join("BACKUP_MANIFEST.json.tmp");
    {
        let mut f = File::create(&mtmp)?;
        f.write_all(JsonValue::Object(manifest).to_canonical_string().as_bytes())?;
        f.sync_data()?;
    }
    fs::rename(&mtmp, &mpath)?;
    sync_dir_best_effort(dst);

    Ok(BackupReport {
        backup_dir: dst.to_string_lossy().into_owned(),
        files_copied,
        total_bytes,
        created_ns,
    })
}

/// Verify every file in `backup_dir` matches its BLAKE3-256 digest and byte size in
/// `BACKUP_MANIFEST.json` using bounded 64 KiB streaming I/O.
pub fn verify_backup(backup_dir: impl AsRef<Path>) -> Result<BackupReport> {
    let dir = backup_dir.as_ref();
    let mpath = dir.join("BACKUP_MANIFEST.json");
    if !mpath.exists() {
        return Err(DbError::NotFound("BACKUP_MANIFEST.json missing".into()));
    }
    let txt = fs::read_to_string(&mpath)?;
    let v = json::parse(&txt)?;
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

    Ok(BackupReport {
        backup_dir: dir.to_string_lossy().into_owned(),
        files_copied: files.len(),
        total_bytes,
        created_ns: v.get("created_ns").and_then(|x| x.as_u64()).unwrap_or(0),
    })
}

/// Verify and atomically restore a snapshot backup cleanly into `target_dir` using a sibling
/// staging directory + atomic directory swap + bounded 64 KiB streaming I/O.
///
/// Safety guarantees:
/// - Verifies every BLAKE3 hash in `backup_dir` BEFORE mutating anything.
/// - Refuses if `target_dir` is equal to or an ancestor of `backup_dir` (never deletes a backup
///   nested inside `target_dir`).
/// - Refuses if `target_dir` exists, is non-empty, and does not appear to be a TrajectDB data dir.
/// - Refuses if `target_dir` is actively locked by a live TrajectDB instance (`.trajectdb.lock`).
/// - Stages and verifies every file into a sibling staging directory before atomically swapping,
///   rolling back on swap failure so a crash mid-restore NEVER leaves `target_dir` corrupted.
pub fn restore_backup(
    backup_dir: impl AsRef<Path>,
    target_dir: impl AsRef<Path>,
) -> Result<BackupReport> {
    // 1. Verify the full backup BEFORE mutating target_dir.
    let report = verify_backup(&backup_dir)?;
    let src = backup_dir.as_ref();
    let dst = target_dir.as_ref();

    let src_canon = fs::canonicalize(src)?;
    let dst_canon = resolve_canonical_best_effort(dst)?;

    // Safety #1: Refuse if `target_dir` is equal to OR an ancestor/parent of `backup_dir`
    // (or `backup_dir` is inside `target_dir`) so restore NEVER wipes its own backup source!
    if src_canon == dst_canon || src_canon.starts_with(&dst_canon) {
        return Err(DbError::InvalidArgument(format!(
            "refusing unsafe restore: target '{}' is equal to or an ancestor of backup '{}'",
            dst.display(),
            src.display()
        )));
    }
    if dst_canon.starts_with(&src_canon) {
        return Err(DbError::InvalidArgument(format!(
            "refusing unsafe restore: target '{}' lies inside backup '{}'",
            dst.display(),
            src.display()
        )));
    }

    // Safety #2: Refuse non-empty unrelated target directory AND refuse locked live data dirs!
    let _target_lock = if dst.exists() {
        if !dst.is_dir() {
            return Err(DbError::InvalidArgument(format!(
                "restore target '{}' exists and is not a directory",
                dst.display()
            )));
        }
        let non_empty = dir_has_any_entries(dst)?;
        if non_empty && !looks_like_trajectdb_data_dir(dst) {
            return Err(DbError::InvalidArgument(format!(
                "refusing to restore into non-empty directory '{}' that does not appear to be a TrajectDB data directory",
                dst.display()
            )));
        }
        Some(DataDirLock::acquire_existing_dir(dst)?)
    } else {
        None
    };

    let txt = fs::read_to_string(src.join("BACKUP_MANIFEST.json"))?;
    let v = json::parse(&txt)?;
    let files = v
        .get("files")
        .and_then(|x| x.as_array())
        .ok_or_else(|| DbError::Corruption("BACKUP_MANIFEST.json missing files array".into()))?;

    let parent_dir = dst_canon.parent().ok_or_else(|| {
        DbError::InvalidArgument(format!(
            "cannot determine parent directory for restore target '{}'",
            dst.display()
        ))
    })?;
    fs::create_dir_all(parent_dir)?;

    let unique_tag = format!("{}_{}", std::process::id(), now_unix_nanos());
    let staging_dir = parent_dir.join(format!(".trajectdb_restore_staging_{unique_tag}"));
    let old_dir = parent_dir.join(format!(".trajectdb_restore_old_{unique_tag}"));
    fs::create_dir_all(&staging_dir)?;

    // Stage all files with streaming 64 KiB copy + inline BLAKE3 re-verification.
    let stage_result: Result<()> = (|| {
        let mut staged_dirs = HashSet::new();
        for entry in files {
            let rel = entry
                .get("path")
                .and_then(|x| x.as_str())
                .ok_or_else(|| DbError::Corruption("backup entry missing path".into()))?;
            let expected_hash = entry
                .get("blake3")
                .and_then(|x| x.as_str())
                .ok_or_else(|| DbError::Corruption("backup entry missing blake3".into()))?;
            validate_safe_rel_path(rel)?;
            let src_file = src.join(rel);
            let staged_file = staging_dir.join(rel);
            if let Some(p) = staged_file.parent() {
                fs::create_dir_all(p)?;
                staged_dirs.insert(p.to_path_buf());
            }
            let (_, actual_hash) = stream_copy_and_hash(&src_file, &staged_file)?;
            if actual_hash != expected_hash {
                return Err(DbError::Corruption(format!(
                    "BLAKE3 mismatch while staging '{rel}': expected {expected_hash}, got {actual_hash}"
                )));
            }
        }
        for d in staged_dirs {
            sync_dir_best_effort(&d);
        }
        sync_dir_best_effort(&staging_dir);
        Ok(())
    })();

    if let Err(e) = stage_result {
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(e);
    }

    // Atomic sibling swap with rollback if swapping fails.
    if dst.exists() {
        if let Err(e) = fs::rename(dst, &old_dir) {
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(DbError::Io(e));
        }
        if let Err(e) = fs::rename(&staging_dir, dst) {
            // Roll back original target directory immediately!
            let _ = fs::rename(&old_dir, dst);
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(DbError::Io(e));
        }
        sync_dir_best_effort(parent_dir);
        drop(_target_lock);
        let _ = fs::remove_dir_all(&old_dir);
    } else {
        if let Err(e) = fs::rename(&staging_dir, dst) {
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(DbError::Io(e));
        }
        sync_dir_best_effort(parent_dir);
    }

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
    for entry in fs::read_dir(cur)? {
        let entry = entry?;
        let p: PathBuf = entry.path();
        if p.is_dir() {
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
}
