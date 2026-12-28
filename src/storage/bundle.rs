//! Atomic Portable Single-File `.tdb` Container (`TDB1` — "SQLite for AI Agents").
//!
//! Packs any TrajectDB database directory (`.tseg` columnar segments, `.tidx` FST indexes,
//! `.pak` Merkle-DAG packs, `.tsst` Eval LSM SSTs, `.tivf`/`.thnsw` vector indexes, manifests)
//! into a **single portable, BLAKE3-verified, Zstd-LDM compressed `.tdb` file** that can be
//! emailed, checked into Git LFS, uploaded to S3/GCS as a single artifact, or opened directly
//! in-process via `trajectdb.open("./agent.tdb")`!
//!
//! Binary layout (`TDB1`):
//! - `[0..4]`   magic `b"TDB1"`
//! - `[4..8]`   format version `u32 = 1`
//! - `[8..12]`  flags `u32 = 0`
//! - `[12..16]` file_count `u32`
//! - `[16..24]` raw_archive_bytes `u64`
//! - `[24..32]` compressed_payload_bytes `u64`
//! - `[32..32+comp]` Zstd-LDM compressed stream of `[u16 rel_path_len][utf8_posix_path][u64 data_len][raw_bytes]`
//! - `[last 36 bytes]` `blake3_digest[32]` (BLAKE3 over header + compressed payload) + `b"TDB1"`

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::crypto::blake3::Blake3Hasher;
use crate::error::{DbError, Result};

pub const TDB1_MAGIC: &[u8; 4] = b"TDB1";
pub const TDB1_VERSION: u32 = 1;
pub const TDB1_HEADER_BYTES: usize = 32;
pub const TDB1_TRAILER_BYTES: usize = 36;
const MAX_TDB1_RAW_BYTES: u64 = 16 * 1024 * 1024 * 1024; // 16 GiB safety cap
/// Framing bytes of every archive entry besides its path and data: `u16` path length and
/// `u64` data length.
const TDB1_ENTRY_FRAMING_BYTES: u64 = 10;
/// Leftover temporary files a pack steps over before it gives up.
const MAX_PACK_TEMP_ATTEMPTS: usize = 1024;

static TDB_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Summary returned by [`pack_dir_to_tdb`] and [`unpack_tdb_to_dir`].
#[derive(Debug, Clone, PartialEq)]
pub struct BundleStats {
    pub file_count: usize,
    /// Uncompressed archive bytes including each path and its 10-byte framing.
    pub raw_bytes: u64,
    pub compressed_bytes: u64,
    pub ratio: f64,
    pub blake3_hex: String,
}

/// Exclusive access to a bundle's *destination*, independent of the inode replaced by rename.
pub struct LockedBundle {
    /// Canonical target path used for lock identity, file I/O, and symlink-safe atomic saves.
    target: PathBuf,
    /// Absolute target path as supplied by the caller, used in user-facing messages.
    display_target: PathBuf,
    /// True when `display_target` and `target` resolve to the same directory entry (differing
    /// only by Windows verbatim/8.3 normalization or a symlinked parent directory).
    same_entry: bool,
    #[cfg(any(unix, windows))]
    _lock: File,
    #[cfg(not(any(unix, windows)))]
    lock_path: PathBuf,
}

/// Resolve a `.tdb` bundle target path to its canonical destination, following symlinks even
/// when the final file (or intermediate directories) does not exist yet. Ensures all symlink
/// and relative aliases share one lock sidecar and atomic saves never replace a symlink.
pub(crate) fn canonicalize_bundle_target(target: &Path) -> Result<PathBuf> {
    const MAX_SYMLINK_DEPTH: usize = 40;
    let mut cur = std::path::absolute(target)?;
    for _ in 0..MAX_SYMLINK_DEPTH {
        match fs::canonicalize(&cur) {
            Ok(canon) => return Ok(canon),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }

        let mut tail: Vec<std::ffi::OsString> = Vec::new();
        let mut probe: &Path = cur.as_path();
        loop {
            match fs::canonicalize(probe) {
                Ok(mut canon) => {
                    for comp in tail.into_iter().rev() {
                        canon.push(comp);
                    }
                    return Ok(canon);
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
            match fs::symlink_metadata(probe) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    let link_target = fs::read_link(probe)?;
                    let mut next = if link_target.is_absolute() {
                        link_target
                    } else {
                        probe
                            .parent()
                            .unwrap_or_else(|| Path::new(""))
                            .join(link_target)
                    };
                    for comp in tail.into_iter().rev() {
                        next.push(comp);
                    }
                    cur = std::path::absolute(&next)?;
                    break;
                }
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
            let Some(name) = probe.file_name() else {
                return Ok(cur);
            };
            tail.push(name.to_os_string());
            let Some(parent) = probe.parent() else {
                return Ok(cur);
            };
            if parent.as_os_str().is_empty() || parent == probe {
                return Ok(cur);
            }
            probe = parent;
        }
    }
    Err(DbError::InvalidArgument(format!(
        "too many levels of symbolic links resolving bundle path '{}'",
        target.display()
    )))
}

/// Strip a Windows verbatim prefix (`\\?\C:\...` or `\\?\UNC\server\share\...`) for
/// user-facing messages when safe. Leaves non-verbatim paths and other platforms unchanged.
#[cfg(windows)]
fn strip_verbatim_prefix(path: &Path) -> PathBuf {
    let Some(s) = path.to_str() else {
        return path.to_path_buf();
    };
    let candidate = if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        if has_unsafe_win32_component(rest) {
            return path.to_path_buf();
        }
        format!(r"\\{rest}")
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        let bytes = rest.as_bytes();
        if bytes.len() < 3
            || !bytes[0].is_ascii_alphabetic()
            || bytes[1] != b':'
            || bytes[2] != b'\\'
            || has_unsafe_win32_component(&rest[3..])
        {
            return path.to_path_buf();
        }
        rest.to_string()
    } else {
        return path.to_path_buf();
    };
    if candidate.encode_utf16().count() >= 260 {
        return path.to_path_buf();
    }
    PathBuf::from(candidate)
}

#[cfg(windows)]
fn has_unsafe_win32_component(rest: &str) -> bool {
    for comp in rest.split('\\') {
        if comp.is_empty() {
            continue;
        }
        if comp == "." || comp == ".." || comp.ends_with('.') || comp.ends_with(' ') {
            return true;
        }
        let stem = comp.split('.').next().unwrap_or(comp);
        if stem.len() <= 4 {
            let upper = stem.to_ascii_uppercase();
            if matches!(
                upper.as_str(),
                "CON"
                    | "PRN"
                    | "AUX"
                    | "NUL"
                    | "COM1"
                    | "COM2"
                    | "COM3"
                    | "COM4"
                    | "COM5"
                    | "COM6"
                    | "COM7"
                    | "COM8"
                    | "COM9"
                    | "LPT1"
                    | "LPT2"
                    | "LPT3"
                    | "LPT4"
                    | "LPT5"
                    | "LPT6"
                    | "LPT7"
                    | "LPT8"
                    | "LPT9"
            ) {
                return true;
            }
        }
    }
    false
}

#[cfg(not(windows))]
fn strip_verbatim_prefix(path: &Path) -> PathBuf {
    path.to_path_buf()
}

fn same_directory_and_name(given: &Path, canonical: &Path) -> bool {
    let (Some(given_parent), Some(canon_parent)) = (given.parent(), canonical.parent()) else {
        return false;
    };
    let (Some(given_name), Some(canon_name)) = (given.file_name(), canonical.file_name()) else {
        return false;
    };
    let names_match = if cfg!(windows) {
        match (given_name.to_str(), canon_name.to_str()) {
            (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
            _ => given_name == canon_name,
        }
    } else {
        given_name == canon_name
    };
    if !names_match {
        return false;
    }
    fs::canonicalize(given_parent).is_ok_and(|p| p == canon_parent)
}

fn format_target_label(display_target: &Path, canonical: &Path, same_entry: bool) -> String {
    if same_entry {
        return format!("'{}'", display_target.display());
    }
    let resolved = strip_verbatim_prefix(canonical);
    if resolved != display_target {
        format!(
            "'{}' (resolved: '{}')",
            display_target.display(),
            resolved.display()
        )
    } else {
        format!("'{}'", display_target.display())
    }
}

impl LockedBundle {
    /// The Node SDK passes a duplicate of its open sidecar descriptor to each CLI invocation.
    /// Never unlink the sidecar or explicitly unlock the shared open file description on Unix:
    /// closing the last descriptor (including on process exit) releases the lock.
    pub fn acquire(target: &Path, inherited: Option<File>) -> Result<Self> {
        let display_target = std::path::absolute(target)?;
        let target = canonicalize_bundle_target(target)?;
        let name = target
            .file_name()
            .ok_or_else(|| DbError::InvalidArgument("expected a bundle file name".into()))?;
        let mut sidecar = std::ffi::OsString::from(".");
        if target
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("tdb"))
        {
            sidecar.push(target.file_stem().unwrap_or(name));
            sidecar.push(".tdb");
        } else {
            sidecar.push(name);
        }
        sidecar.push(".lock");
        let lock_path = target.with_file_name(sidecar);
        if inherited.is_none()
            && let Some(parent) = target.parent()
        {
            fs::create_dir_all(parent)?;
        }
        let same_entry = same_directory_and_name(&display_target, &target);
        let target_label = format_target_label(&display_target, &target, same_entry);
        let lock_display = if same_entry
            && let (Some(parent), Some(lock_name)) = (display_target.parent(), lock_path.file_name())
        {
            parent.join(lock_name)
        } else {
            strip_verbatim_prefix(&lock_path)
        };
        let busy = || {
            DbError::Storage(format!(
                ".tdb file {target_label} is already locked by another active handle (lock: {})",
                lock_display.display()
            ))
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
            #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
            const O_NOFOLLOW: i32 = 0x0100;
            // Linux arm, aarch64 and powerpc define O_NOFOLLOW as 0o100000. On
            // powerpc 0o400000 is O_DIRECT, so it must not take the generic value.
            #[cfg(all(
                target_os = "linux",
                any(
                    target_arch = "aarch64",
                    target_arch = "arm",
                    target_arch = "powerpc",
                    target_arch = "powerpc64"
                )
            ))]
            const O_NOFOLLOW: i32 = 0o100000;
            #[cfg(all(
                target_os = "linux",
                not(any(
                    target_arch = "aarch64",
                    target_arch = "arm",
                    target_arch = "powerpc",
                    target_arch = "powerpc64"
                ))
            ))]
            const O_NOFOLLOW: i32 = 0o400000;
            #[cfg(not(any(
                target_os = "macos",
                target_os = "ios",
                target_os = "freebsd",
                target_os = "linux"
            )))]
            const O_NOFOLLOW: i32 = 0;

            let file = match inherited {
                Some(file) => file,
                None => File::options()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(false)
                    .custom_flags(O_NOFOLLOW)
                    .open(&lock_path)?,
            };
            let actual = file.metadata()?;
            let expected = fs::symlink_metadata(&lock_path)?;
            if !expected.is_file()
                || actual.dev() != expected.dev()
                || actual.ino() != expected.ino()
            {
                return Err(DbError::Storage(format!(
                    "wrong lock file for .tdb target {target_label}"
                )));
            }
            // Existing native releases leave PID diagnostics in this sidecar
            // after close. Only the kernel lock indicates a live writer.
            if let Err(e) = super::backup::try_flock_exclusive(&file) {
                return Err(if e.kind() == std::io::ErrorKind::WouldBlock {
                    busy()
                } else {
                    e.into()
                });
            }
            Ok(Self {
                target,
                display_target,
                same_entry,
                _lock: file,
            })
        }
        #[cfg(not(unix))]
        if inherited.is_some() {
            return Err(DbError::InvalidArgument(
                "inherited bundle locks require Unix".into(),
            ));
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            use std::os::windows::io::AsRawHandle;

            const ERROR_SHARING_VIOLATION: i32 = 32;
            const ERROR_LOCK_VIOLATION: i32 = 33;
            const LOCKFILE_FAIL_IMMEDIATELY: u32 = 0x0000_0001;
            const LOCKFILE_EXCLUSIVE_LOCK: u32 = 0x0000_0002;
            // Open a symlink at the lock path itself instead of its target (the Unix branch
            // uses O_NOFOLLOW), so a planted link cannot make this open create or lock another
            // file.
            const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

            #[repr(C)]
            struct Overlapped {
                internal: usize,
                internal_high: usize,
                offset: u32,
                offset_high: u32,
                h_event: *mut std::ffi::c_void,
            }

            unsafe extern "system" {
                fn LockFileEx(
                    h_file: *mut std::ffi::c_void,
                    dw_flags: u32,
                    dw_reserved: u32,
                    n_number_of_bytes_to_lock_low: u32,
                    n_number_of_bytes_to_lock_high: u32,
                    lp_overlapped: *mut Overlapped,
                ) -> i32;
            }

            // Open or create the sidecar without unlinking so a stale file from
            // a previous crash never wedges new handles; LockFileEx arbitrates
            // exclusive ownership and the OS releases it on process exit.
            let file = File::options()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(&lock_path)
                .map_err(|e| {
                    if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION) {
                        busy()
                    } else {
                        DbError::from(e)
                    }
                })?;
            // Same check as the Unix branch: the lock must be a regular file, not a symlink.
            if !file.metadata()?.is_file() {
                return Err(DbError::Storage(format!(
                    "wrong lock file for .tdb target {target_label}"
                )));
            }

            let mut overlapped = Overlapped {
                internal: 0,
                internal_high: 0,
                offset: 0,
                offset_high: 0,
                h_event: std::ptr::null_mut(),
            };
            // SAFETY: `file` is an open synchronous Windows file handle and `&mut overlapped` is
            // a valid zero-initialized `OVERLAPPED` struct alive for the synchronous call.
            let locked = unsafe {
                LockFileEx(
                    file.as_raw_handle(),
                    LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                    0,
                    1,
                    0,
                    &mut overlapped,
                )
            };
            if locked == 0 {
                let err = std::io::Error::last_os_error();
                return Err(if err.raw_os_error() == Some(ERROR_LOCK_VIOLATION) {
                    busy()
                } else {
                    DbError::from(err)
                });
            }
            Ok(Self {
                target,
                display_target,
                same_entry,
                _lock: file,
            })
        }
        #[cfg(not(any(unix, windows)))]
        {
            if let Err(e) = File::create_new(&lock_path) {
                return Err(if e.kind() == std::io::ErrorKind::AlreadyExists {
                    busy()
                } else {
                    e.into()
                });
            }
            Ok(Self {
                target,
                display_target,
                same_entry,
                lock_path,
            })
        }
    }

    pub(crate) fn target(&self) -> &Path {
        &self.target
    }

    fn display_target_label(&self) -> String {
        format_target_label(&self.display_target, &self.target, self.same_entry)
    }

    fn display_target_unquoted(&self) -> String {
        if self.same_entry {
            return self.display_target.display().to_string();
        }
        let resolved = strip_verbatim_prefix(&self.target);
        if resolved != self.display_target {
            format!(
                "{} (resolved: {})",
                self.display_target.display(),
                resolved.display()
            )
        } else {
            self.display_target.display().to_string()
        }
    }

    pub fn display_entry(&self, path: &Path) -> PathBuf {
        if self.same_entry
            && let (Some(canon_parent), Some(entry_parent), Some(given_parent), Some(name)) = (
                self.target.parent(),
                path.parent(),
                self.display_target.parent(),
                path.file_name(),
            )
            && entry_parent == canon_parent
        {
            return given_parent.join(name);
        }
        strip_verbatim_prefix(path)
    }

    /// Return `true` only when `path` names a `work.ready-v1.<16hex>` directory
    /// directly inside this bundle's canonical parent directory.
    pub fn is_owned_ready_workspace(&self, path: &Path) -> bool {
        let (Some(canon_parent), Some(path_parent)) = (self.target.parent(), path.parent()) else {
            return false;
        };
        let same_parent = path_parent == canon_parent
            || fs::canonicalize(path_parent).is_ok_and(|p| p == canon_parent);
        if !same_parent {
            return false;
        }
        let ready_prefix = self.workspace_prefix("work.ready-v1");
        path.file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.strip_prefix(&ready_prefix))
            .is_some_and(|id| id.len() == 16 && id.bytes().all(|b| b.is_ascii_hexdigit()))
    }

    fn workspace_prefix(&self, state: &str) -> String {
        let stem = self.target.file_stem().and_then(|s| s.to_str()).unwrap_or("agent");
        format!(".{stem}.tdb.{state}.")
    }

    fn private_workspace(&self) -> PathBuf {
        self.target.with_file_name(format!(
            "{}{}",
            self.workspace_prefix("tmp.session-v1"),
            crate::model::ids::SpanId::new_random().to_hex()
        ))
    }

    /// Publish a workspace only after a complete, verified extraction. The rename
    /// is on the same filesystem. No client can write until the parent is synced.
    pub fn prepare_workspace(&self) -> Result<PathBuf> {
        self.recover_orphan()?;
        let staging = self.private_workspace();
        let work = self.target.with_file_name(format!(
            "{}{}",
            self.workspace_prefix("work.ready-v1"),
            crate::model::ids::SpanId::new_random().to_hex()
        ));
        fs::create_dir(&staging)?;
        let prepared = (|| -> Result<()> {
            if self.target.try_exists()? {
                unpack_into(&self.target, &staging, true)?;
            }
            sync_bundle_dir(&staging)?;
            fs::rename(&staging, &work)?;
            sync_bundle_dir(self.target.parent().expect("absolute bundle path"))
        })();
        if let Err(error) = prepared {
            let _ = fs::remove_dir_all(&staging);
            return Err(error);
        }
        Ok(work)
    }

    /// First withdraw the directory from recovery. A crash partway through
    /// recursive deletion must never make a partial tree look like a writer.
    pub fn retire_workspace(&self, work: &Path) -> Result<()> {
        let retired = self.private_workspace();
        fs::rename(work, &retired)?;
        sync_bundle_dir(self.target.parent().expect("absolute bundle path"))?;
        fs::remove_dir_all(retired)?;
        Ok(())
    }

    /// Recover a writer that crashed before its final pack, whichever SDK opens next.
    fn recover_orphan(&self) -> Result<()> {
        let tdb_path = self.target();
        let parent = tdb_path.parent().expect("absolute bundle path");
        let work_prefix = self.workspace_prefix("work");
        let ready_prefix = self.workspace_prefix("work.ready-v1");
        let private_prefix = self.workspace_prefix("tmp.session-v1");
        let owned = |name: &str, prefix: &str| {
            name.strip_prefix(prefix).is_some_and(|id| {
                id.len() == 16 && id.bytes().all(|b| b.is_ascii_hexdigit())
            })
        };
        let mut orphans: Vec<PathBuf> = Vec::new();
        for entry in fs::read_dir(parent)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if !entry.file_type()?.is_dir() {
                continue;
            }
            if name.starts_with(&work_prefix) {
                orphans.push(entry.path());
            } else if owned(name, &private_prefix) {
                // The bundle lock excludes other sessions. These are either
                // incomplete extractions or already retired, saved snapshots.
                fs::remove_dir_all(entry.path())?;
            }
        }
        orphans.sort();
        if orphans.len() > 1 {
            let listed = orphans
                .iter()
                .map(|p| self.display_entry(p).display().to_string())
                .collect::<Vec<_>>()
                .join(", ");
            return Err(DbError::Storage(format!(
                "multiple orphan .tdb work directories found for {}: [{}]; resolve manually before reopening",
                self.display_target_label(),
                listed
            )));
        }
        if let Some(orphan_dir) = orphans.into_iter().next() {
            if fs::read_dir(&orphan_dir)?.next().is_none() && tdb_path.try_exists()? {
                fs::remove_dir(&orphan_dir)?;
            } else {
                // Legacy writers extracted directly into .work.<pid>.<seq>.
                // Their abandoned directories can contain either a partial
                // unpack or unsaved writes. Keep both copies for inspection.
                if !orphan_dir.file_name().and_then(|n| n.to_str()).is_some_and(|n| owned(n, &ready_prefix)) {
                    return Err(DbError::Storage(format!(
                        "unverified .tdb workspace '{}': preserve and inspect it separately before reopening {} (see `trajectdb embedded-recover {} --inspect`)",
                        self.display_entry(&orphan_dir).display(),
                        self.display_target_label(),
                        self.display_target.display()
                    )));
                }
                let recovered_db = crate::engine::TrajectDb::open_path(&orphan_dir)?;
                recovered_db.flush()?;
                recovered_db.custom_tables().flush_all()?;
                drop(recovered_db);
                self.pack(&orphan_dir).map_err(|e| {
                    DbError::Storage(format!(
                        "{e}. Recovery data retained at {}",
                        self.display_entry(&orphan_dir).display()
                    ))
                })?;
                self.retire_workspace(&orphan_dir)?;
            }
        }
        Ok(())
    }

    pub fn unpack_if_present(&self, work_dir: &Path) -> Result<()> {
        self.recover_orphan()?;
        if self.target.try_exists()? {
            // The session owns `work_dir` (it holds the bundle lock), so this internal path
            // skips the empty-destination check that guards user-facing unpacks.
            unpack_into(&self.target, work_dir, false)?;
        }
        Ok(())
    }

    pub fn pack(&self, src_dir: &Path) -> Result<BundleStats> {
        pack_locked(src_dir, self)
    }
}

#[cfg(not(any(unix, windows)))]
impl Drop for LockedBundle {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.lock_path);
    }
}

/// Atomically pack a TrajectDB directory, refusing to replace a bundle in active use.
pub fn pack_dir_to_tdb(src_dir: impl AsRef<Path>, out_tdb: impl AsRef<Path>) -> Result<BundleStats> {
    let src_dir = src_dir.as_ref();
    if !src_dir.is_dir() {
        return Err(DbError::InvalidArgument(format!(
            "source path '{}' is not a directory",
            src_dir.display()
        )));
    }
    LockedBundle::acquire(out_tdb.as_ref(), None)?.pack(src_dir)
}

/// Refuse a sorted file list that would store two files under one archive path.
fn refuse_duplicate_paths(sorted: &[(String, PathBuf)]) -> Result<()> {
    match sorted.windows(2).find(|pair| pair[0].0 == pair[1].0) {
        Some(pair) => Err(DbError::InvalidArgument(format!(
            "'{}' and '{}' would share the archive path '{}'",
            pair[0].1.display(),
            pair[1].1.display(),
            pair[0].0
        ))),
        None => Ok(()),
    }
}

/// Create the temporary file a pack writes before renaming it over `out_tdb`.
///
/// The file is always new: an existing entry with the same name, including a symlink, is never
/// opened, truncated or removed. A file left by a killed process can carry this process's ID
/// (process IDs repeat across container restarts), so a taken name moves on to the next one.
fn create_pack_temp(out_tdb: &Path, seq: &AtomicU64) -> Result<(PathBuf, File)> {
    for _ in 0..MAX_PACK_TEMP_ATTEMPTS {
        let n = seq.fetch_add(1, Ordering::Relaxed);
        let mut name = out_tdb.as_os_str().to_os_string();
        name.push(format!(".tmp.{}.{n}", std::process::id()));
        let path = PathBuf::from(name);
        match File::create_new(&path) {
            Ok(file) => return Ok((path, file)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.into()),
        }
    }
    Err(DbError::Storage(format!(
        "no free temporary file name next to '{}' after {MAX_PACK_TEMP_ATTEMPTS} attempts; remove its leftover .tmp files",
        out_tdb.display()
    )))
}

#[cfg(test)]
thread_local! {
    /// Runs once on the packing thread after all file lengths are recorded and before the first
    /// file is read.
    static BEFORE_PACK_READS_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) struct PackHookGuard;

#[cfg(test)]
impl Drop for PackHookGuard {
    fn drop(&mut self) {
        BEFORE_PACK_READS_HOOK.with_borrow_mut(|slot| *slot = None);
    }
}

#[cfg(test)]
pub(crate) fn on_before_pack_reads(f: impl FnOnce() + 'static) -> PackHookGuard {
    BEFORE_PACK_READS_HOOK.with_borrow_mut(|slot| *slot = Some(Box::new(f)));
    PackHookGuard
}

fn pack_locked(src_dir: &Path, bundle: &LockedBundle) -> Result<BundleStats> {
    let out_tdb = bundle.target();
    let mut rel_files: Vec<(String, PathBuf)> = Vec::new();
    collect_files_sorted(src_dir, src_dir, &mut rel_files)?;
    rel_files.sort_by(|a, b| a.0.cmp(&b.0));
    refuse_duplicate_paths(&rel_files)?;

    // Preflight the complete archive, before reading any file or touching a prior
    // bundle. Even sparse input must fit the exact uncompressed limit used by unpack.
    let file_count = u32::try_from(rel_files.len())
        .map_err(|_| DbError::PayloadTooLarge("too many files for TDB1".into()))?;
    let mut raw_archive_bytes = 0_u64;
    let mut lengths = Vec::with_capacity(rel_files.len());
    for (rel, path) in &rel_files {
        sanitize_relative_path(rel)?;
        if rel.len() > u16::MAX as usize {
            return Err(DbError::InvalidArgument(format!(
                "path too long for TDB1 archive: {rel}"
            )));
        }
        let len = fs::metadata(path)?.len();
        raw_archive_bytes = raw_archive_bytes
            .checked_add(TDB1_ENTRY_FRAMING_BYTES + rel.len() as u64)
            .and_then(|n| n.checked_add(len))
            .ok_or_else(|| DbError::PayloadTooLarge("TDB1 archive length overflow".into()))?;
        lengths.push(len);
    }
    if raw_archive_bytes > MAX_TDB1_RAW_BYTES {
        return Err(DbError::PayloadTooLarge(format!(
            ".tdb raw archive is {raw_archive_bytes} bytes, exceeding the 16 GiB limit ({MAX_TDB1_RAW_BYTES} bytes)"
        )));
    }
    let capacity = usize::try_from(raw_archive_bytes)
        .map_err(|_| DbError::PayloadTooLarge(".tdb raw size exceeds platform capacity".into()))?;
    let mut raw_stream = Vec::new();
    raw_stream.try_reserve_exact(capacity)
        .map_err(|e| DbError::ResourceExhausted(format!("allocating .tdb archive: {e}")))?;
    #[cfg(test)]
    if let Some(hook) = BEFORE_PACK_READS_HOOK.with_borrow_mut(Option::take) {
        hook();
    }
    for ((rel, path), len) in rel_files.iter().zip(lengths) {
        raw_stream.extend_from_slice(&(rel.len() as u16).to_le_bytes());
        raw_stream.extend_from_slice(rel.as_bytes());
        raw_stream.extend_from_slice(&len.to_le_bytes());
        // Bound the read even if a file grows between metadata collection and packing.
        let mut file = File::open(path)?;
        let bytes = (&mut file).take(len).read_to_end(&mut raw_stream)?;
        if bytes as u64 != len || file.read(&mut [0; 1])? != 0 {
            return Err(DbError::Storage(format!("file changed size while packing: {rel}")));
        }
    }

    let compressed = if raw_stream.is_empty() {
        Vec::new()
    } else if raw_stream.len() >= 128 * 1024 {
        let mut comp = zstd::bulk::Compressor::new(6)
            .map_err(|e| DbError::Codec(format!("TDB1 Zstd init: {e}")))?;
        let _ = comp.set_parameter(zstd::zstd_safe::CParameter::EnableLongDistanceMatching(true));
        let _ = comp.set_parameter(zstd::zstd_safe::CParameter::WindowLog(25));
        comp.compress(&raw_stream)
            .map_err(|e| DbError::Codec(format!("TDB1 Zstd-LDM compress: {e}")))?
    } else {
        zstd::bulk::compress(&raw_stream, 6)
            .map_err(|e| DbError::Codec(format!("TDB1 Zstd compress: {e}")))?
    };

    let mut header = [0u8; TDB1_HEADER_BYTES];
    header[0..4].copy_from_slice(TDB1_MAGIC);
    header[4..8].copy_from_slice(&TDB1_VERSION.to_le_bytes());
    header[8..12].copy_from_slice(&0u32.to_le_bytes());
    header[12..16].copy_from_slice(&file_count.to_le_bytes());
    header[16..24].copy_from_slice(&raw_archive_bytes.to_le_bytes());
    header[24..32].copy_from_slice(&(compressed.len() as u64).to_le_bytes());

    let mut hasher = Blake3Hasher::new();
    hasher.update(&header);
    hasher.update(&compressed);
    let digest = hasher.finalize();

    let (tmp_path, mut f) = create_pack_temp(out_tdb, &TDB_TMP_SEQ)?;
    let mut write_res: Result<()> = (|| {
        f.write_all(&header)?;
        f.write_all(&compressed)?;
        f.write_all(&digest)?;
        f.write_all(TDB1_MAGIC)?;
        f.sync_data()?;
        Ok(())
    })();
    // Windows cannot replace a file through a path that is still open here.
    drop(f);
    if write_res.is_ok() {
        write_res = fs::rename(&tmp_path, out_tdb).map_err(Into::into);
    }
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    if let Some(parent) = out_tdb.parent()
        && !parent.as_os_str().is_empty()
    {
        // Do not retire the last recovery copy until the replacement is durable.
        sync_bundle_dir(parent)?;
    }

    let final_bytes = (TDB1_HEADER_BYTES + compressed.len() + TDB1_TRAILER_BYTES) as u64;
    let ratio = if final_bytes > 0 {
        raw_archive_bytes as f64 / final_bytes as f64
    } else {
        1.0
    };
    Ok(BundleStats {
        file_count: rel_files.len(),
        raw_bytes: raw_archive_bytes,
        compressed_bytes: final_bytes,
        ratio,
        blake3_hex: bytes_to_hex(&digest),
    })
}

/// Verify cryptographic BLAKE3 integrity and unpack a single-file `.tdb` container into `dst_dir`.
///
/// `dst_dir` must not exist yet or must be an empty directory. A directory holding any entry
/// (a live data directory always holds `.trajectdb.lock`) is refused before a byte is written,
/// so an unpack can never overwrite acknowledged data.
pub fn unpack_tdb_to_dir(tdb_path: impl AsRef<Path>, dst_dir: impl AsRef<Path>) -> Result<BundleStats> {
    let dst_dir = dst_dir.as_ref();
    ensure_unpack_destination_empty(dst_dir)?;
    unpack_into(tdb_path.as_ref(), dst_dir, false)
}

/// Refuse an unpack destination that exists and is not an empty directory. Reads only.
fn ensure_unpack_destination_empty(dst_dir: &Path) -> Result<()> {
    let meta = match fs::symlink_metadata(dst_dir) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    if meta.file_type().is_symlink() {
        return Err(DbError::InvalidArgument(format!(
            "refusing to unpack .tdb into symlink directory '{}'",
            dst_dir.display()
        )));
    }
    if !meta.is_dir() {
        return Err(DbError::InvalidArgument(format!(
            "refusing to unpack .tdb into '{}': it exists and is not a directory",
            dst_dir.display()
        )));
    }
    if dst_dir
        .join(crate::storage::backup::DATA_DIR_LOCK_FILE)
        .symlink_metadata()
        .is_ok()
    {
        return Err(DbError::InvalidArgument(format!(
            "refusing to unpack .tdb into '{}': it is a TrajectDB data directory ({} present, possibly held by a running server); unpack into a new or empty directory",
            dst_dir.display(),
            crate::storage::backup::DATA_DIR_LOCK_FILE
        )));
    }
    if let Some(entry) = fs::read_dir(dst_dir)?.next() {
        let _ = entry?;
        return Err(DbError::InvalidArgument(format!(
            "refusing to unpack .tdb into non-empty directory '{}'; unpack into a new or empty directory",
            dst_dir.display()
        )));
    }
    Ok(())
}

fn sync_bundle_dir(path: &Path) -> Result<()> {
    // A no-op on Windows; see `kernel_io::sync_dir`.
    crate::storage::kernel_io::sync_dir(path)?;
    Ok(())
}

fn unpack_into(tdb_path: &Path, dst_dir: &Path, durable: bool) -> Result<BundleStats> {
    let mut buf = Vec::new();
    File::open(tdb_path)?.read_to_end(&mut buf)?;

    if buf.len() < TDB1_HEADER_BYTES + TDB1_TRAILER_BYTES {
        return Err(DbError::Corruption("truncated .tdb file".into()));
    }
    if &buf[0..4] != TDB1_MAGIC || &buf[buf.len() - 4..] != TDB1_MAGIC {
        return Err(DbError::Corruption("invalid .tdb magic bytes".into()));
    }
    let version = u32::from_le_bytes(buf[4..8].try_into().unwrap());
    if version != TDB1_VERSION {
        return Err(DbError::Corruption(format!(
            "unsupported .tdb version {version}"
        )));
    }
    let flags = u32::from_le_bytes(buf[8..12].try_into().unwrap());
    if flags != 0 {
        return Err(DbError::Corruption(format!(
            "unsupported .tdb flags 0x{flags:08x}"
        )));
    }
    let file_count = u32::from_le_bytes(buf[12..16].try_into().unwrap()) as usize;
    let raw_archive_bytes = u64::from_le_bytes(buf[16..24].try_into().unwrap());
    let comp_bytes = u64::from_le_bytes(buf[24..32].try_into().unwrap());
    let expected_total = (TDB1_HEADER_BYTES as u64)
        .checked_add(comp_bytes)
        .and_then(|v| v.checked_add(TDB1_TRAILER_BYTES as u64))
        .ok_or_else(|| DbError::Corruption(".tdb header length overflow".into()))?;
    if expected_total != buf.len() as u64 {
        return Err(DbError::Corruption(format!(
            ".tdb length mismatch: header claims {expected_total}B, file is {}B",
            buf.len()
        )));
    }
    if raw_archive_bytes > MAX_TDB1_RAW_BYTES {
        return Err(DbError::Corruption("oversized .tdb raw payload".into()));
    }

    let comp_usize = usize::try_from(comp_bytes)
        .map_err(|_| DbError::Corruption(".tdb compressed length overflow".into()))?;
    let payload_end = TDB1_HEADER_BYTES
        .checked_add(comp_usize)
        .ok_or_else(|| DbError::Corruption(".tdb payload end overflow".into()))?;
    let stored_digest = &buf[payload_end..payload_end + 32];
    let mut hasher = Blake3Hasher::new();
    hasher.update(&buf[..payload_end]);
    let computed = hasher.finalize();
    if computed.as_slice() != stored_digest {
        return Err(DbError::Corruption(
            ".tdb BLAKE3 integrity verification failed (file corrupted or tampered)".into(),
        ));
    }

    // The digest carries no key, so the header is still untrusted here. Refuse an entry count
    // the declared payload cannot hold before anything is decompressed, sized or written.
    if file_count as u64 > raw_archive_bytes / TDB1_ENTRY_FRAMING_BYTES {
        return Err(DbError::Corruption(format!(
            ".tdb header claims {file_count} entries, more than its {raw_archive_bytes} byte payload can hold"
        )));
    }

    let raw_archive_usize = usize::try_from(raw_archive_bytes)
        .map_err(|_| DbError::Corruption(".tdb raw_archive_bytes exceeds usize".into()))?;
    let raw_stream = if raw_archive_usize == 0 {
        Vec::new()
    } else {
        let dec = crate::codec::compress::zstd_decompress_bounded(
            &buf[TDB1_HEADER_BYTES..payload_end],
            raw_archive_usize,
        )
        .map_err(|e| DbError::Corruption(format!(".tdb Zstd decode failed: {e}")))?;
        if dec.len() != raw_archive_usize {
            return Err(DbError::Corruption(format!(
                ".tdb Zstd decoded len {} != declared {raw_archive_usize}",
                dec.len()
            )));
        }
        dec
    };

    if let Ok(meta) = fs::symlink_metadata(dst_dir)
        && meta.file_type().is_symlink()
    {
        return Err(DbError::Corruption(format!(
            "refusing to unpack .tdb into symlink directory '{}'",
            dst_dir.display()
        )));
    }
    fs::create_dir_all(dst_dir)?;
    let mut pos = 0usize;
    let mut extracted = 0usize;
    let mut created_dirs = Vec::new();
    // Grows with the entries actually read, never with the count the header claims.
    let mut seen_paths: HashSet<PathBuf> = HashSet::new();
    for _ in 0..file_count {
        let plen_end = pos
            .checked_add(2)
            .ok_or_else(|| DbError::Corruption("overflow in .tdb path len".into()))?;
        if plen_end > raw_stream.len() {
            return Err(DbError::Corruption("truncated .tdb entry path len".into()));
        }
        let plen = u16::from_le_bytes(raw_stream[pos..plen_end].try_into().unwrap()) as usize;
        pos = plen_end;
        let path_end = pos
            .checked_add(plen)
            .ok_or_else(|| DbError::Corruption("overflow in .tdb path".into()))?;
        let dlen_end = path_end
            .checked_add(8)
            .ok_or_else(|| DbError::Corruption("overflow in .tdb data len".into()))?;
        if dlen_end > raw_stream.len() {
            return Err(DbError::Corruption("truncated .tdb entry header".into()));
        }
        let rel_str = std::str::from_utf8(&raw_stream[pos..path_end])
            .map_err(|e| DbError::Corruption(format!("invalid UTF-8 path in .tdb: {e}")))?;
        let dlen_u64 = u64::from_le_bytes(raw_stream[path_end..dlen_end].try_into().unwrap());
        let dlen = usize::try_from(dlen_u64)
            .map_err(|_| DbError::Corruption("overflow in .tdb entry data length".into()))?;
        pos = dlen_end;
        let data_end = pos
            .checked_add(dlen)
            .ok_or_else(|| DbError::Corruption("overflow in .tdb entry data end".into()))?;
        if data_end > raw_stream.len() {
            return Err(DbError::Corruption("truncated .tdb entry data".into()));
        }
        let safe_rel = sanitize_relative_path(rel_str)?;
        if seen_paths.contains(&safe_rel) {
            return Err(DbError::Corruption(format!(
                "duplicate path in .tdb archive: '{rel_str}'"
            )));
        }
        // Reject any pre-existing symlink at any ancestor directory or final destination file!
        let mut cur = dst_dir.to_path_buf();
        let comps: Vec<_> = safe_rel.components().collect();
        for (ci, comp) in comps.iter().enumerate() {
            cur.push(comp);
            match fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(DbError::Corruption(format!(
                            "refusing to unpack .tdb through pre-existing symlink '{}'",
                            cur.display()
                        )));
                    }
                    if ci + 1 < comps.len() && !meta.is_dir() {
                        return Err(DbError::Corruption(format!(
                            "non-directory path component '{}' while unpacking .tdb",
                            cur.display()
                        )));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    if ci + 1 < comps.len() {
                        fs::create_dir(&cur)?;
                        if durable {
                            created_dirs.push(cur.clone());
                        }
                    }
                }
                Err(e) => return Err(e.into()),
            }
        }
        let mut file = File::create(&cur)?;
        file.write_all(&raw_stream[pos..data_end])?;
        if durable {
            file.sync_all()?;
        }
        pos = data_end;
        extracted += 1;
        seen_paths.insert(safe_rel);
    }
    if pos != raw_stream.len() {
        return Err(DbError::Corruption(format!(
            ".tdb archive has {} unexpected trailing bytes",
            raw_stream.len() - pos
        )));
    }

    // A parent is always created before its children. Sync it after them.
    for dir in created_dirs.iter().rev() {
        sync_bundle_dir(dir)?;
    }

    let file_bytes = buf.len() as u64;
    let ratio = if file_bytes > 0 {
        raw_archive_bytes as f64 / file_bytes as f64
    } else {
        1.0
    };
    Ok(BundleStats {
        file_count: extracted,
        raw_bytes: raw_archive_bytes,
        compressed_bytes: file_bytes,
        ratio,
        blake3_hex: bytes_to_hex(&computed),
    })
}

fn collect_files_sorted(root: &Path, dir: &Path, out: &mut Vec<(String, PathBuf)>) -> Result<()> {
    let mut entries: Vec<(PathBuf, bool)> = Vec::new();
    for ent in fs::read_dir(dir)? {
        let ent = ent?;
        let ftype = ent.file_type()?;
        // Never follow symlinks (prevents infinite cycles and host file exfiltration!).
        if ftype.is_symlink() {
            continue;
        }
        let p = ent.path();
        if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
            // Skip transient lock/tmp files so bundles stay clean & atomic.
            if name.ends_with(".tmp")
                || name.contains(".tmp.")
                || name.ends_with(".lock")
                || name == ".DS_Store"
            {
                continue;
            }
        }
        if ftype.is_dir() || ftype.is_file() {
            entries.push((p, ftype.is_dir()));
        }
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    for (p, is_dir) in entries {
        if is_dir {
            collect_files_sorted(root, &p, out)?;
        } else {
            let rel = p
                .strip_prefix(root)
                .map_err(|e| DbError::Io(std::io::Error::other(e.to_string())))?;
            let mut parts = Vec::new();
            for comp in rel.components() {
                if let Component::Normal(os) = comp {
                    // A lossy name could collide with another file or restore under a
                    // different name.
                    let name = os.to_str().ok_or_else(|| {
                        DbError::InvalidArgument(format!(
                            "file name is not valid UTF-8 and cannot be stored in a .tdb archive: '{}'",
                            p.display()
                        ))
                    })?;
                    parts.push(name.to_owned());
                }
            }
            if !parts.is_empty() {
                out.push((parts.join("/"), p));
            }
        }
    }
    Ok(())
}

fn sanitize_relative_path(rel: &str) -> Result<PathBuf> {
    if rel.is_empty() || rel.starts_with('/') || rel.starts_with('\\') {
        return Err(DbError::Corruption(format!(
            "illegal absolute path in .tdb archive: '{rel}'"
        )));
    }
    let mut out = PathBuf::new();
    for part in rel.split('/') {
        if part.is_empty()
            || part == "."
            || part == ".."
            || part.contains('\\')
            || part.contains(':')
            || part.contains('\0')
        {
            return Err(DbError::Corruption(format!(
                "illegal path traversal component in .tdb archive: '{rel}'"
            )));
        }
        out.push(part);
    }
    Ok(out)
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

// Operator resolution of workspaces that an open refuses (`trajectdb embedded-recover`).
//
// An open never adopts a legacy `.<stem>.tdb.work.<pid>.<seq>` directory: it can hold a
// partial unpack as well as unsaved writes. `adopt_legacy_workspace` packs such a directory
// only when every file of the bundle is present in it byte-identical or extended (the bundle
// copy is a prefix of the workspace copy, as when records were appended), no older client that
// may still write to it is running, and nothing changes in it while it is checked and copied.
// Nothing is ever deleted: an adopted or set-aside directory is renamed out of the recovery
// namespace and kept for the operator.

/// How long `trajectdb embedded-recover --adopt` watches a workspace for writes before and
/// while it is checked and copied.
pub const ADOPT_SETTLE: std::time::Duration = std::time::Duration::from_secs(2);

/// How one bundle file compares with the same path in a workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileMatch {
    Identical,
    /// The workspace copy starts with the bundle copy and continues (appended records).
    Extended,
    Changed,
    Missing,
}

#[derive(Debug, Default)]
struct WorkspaceComparison {
    identical: usize,
    extended: Vec<String>,
    changed: Vec<String>,
    missing: Vec<String>,
    only_in_workspace: usize,
}

impl WorkspaceComparison {
    fn summary(&self) -> String {
        format!(
            "{} identical, {} extended, {} changed, {} missing, {} only in the workspace",
            self.identical,
            self.extended.len(),
            self.changed.len(),
            self.missing.len(),
            self.only_in_workspace
        )
    }

    /// The content check of `--adopt`: every bundle file must be present in the workspace,
    /// byte-identical or extended. Returns the failed check and the files it names.
    fn refusal(&self) -> Option<(&'static str, String)> {
        if !self.missing.is_empty() {
            return Some(("bundle_file_missing", name_list(&self.missing)));
        }
        if !self.changed.is_empty() {
            return Some(("bundle_file_changed", name_list(&self.changed)));
        }
        None
    }
}

fn name_list(names: &[String]) -> String {
    const SHOWN: usize = 10;
    let mut out = names.iter().take(SHOWN).cloned().collect::<Vec<_>>().join(", ");
    if names.len() > SHOWN {
        out = format!("{out} and {} more", names.len() - SHOWN);
    }
    out
}

fn refused(check: &str, detail: impl std::fmt::Display) -> DbError {
    DbError::Storage(format!("embedded-recover refused ({check}): {detail}"))
}

/// Compare a bundle file with the workspace file at the same path, reading both in chunks.
fn compare_with_bundle_file(bundle_file: &Path, work_file: Option<&Path>) -> Result<FileMatch> {
    let Some(work_file) = work_file else {
        return Ok(FileMatch::Missing);
    };
    let work_len = fs::symlink_metadata(work_file)?.len();
    let bundle_len = fs::metadata(bundle_file)?.len();
    if work_len < bundle_len {
        return Ok(FileMatch::Changed);
    }
    let mut bundle_reader = File::open(bundle_file)?;
    let mut work_reader = File::open(work_file)?;
    let mut bundle_buf = vec![0u8; 64 * 1024];
    let mut work_buf = vec![0u8; 64 * 1024];
    let mut remaining = bundle_len;
    while remaining > 0 {
        let n = usize::try_from(remaining.min(bundle_buf.len() as u64)).unwrap_or(bundle_buf.len());
        bundle_reader.read_exact(&mut bundle_buf[..n])?;
        work_reader.read_exact(&mut work_buf[..n])?;
        if bundle_buf[..n] != work_buf[..n] {
            return Ok(FileMatch::Changed);
        }
        remaining -= n as u64;
    }
    Ok(if work_len == bundle_len {
        FileMatch::Identical
    } else {
        FileMatch::Extended
    })
}

/// Compare every file of an unpacked bundle with a workspace. Only the files the copy step
/// would take count as present (`collect_files_sorted` skips symlinks and transient files).
fn compare_workspace_with_bundle(bundle_dir: &Path, work: &Path) -> Result<WorkspaceComparison> {
    let mut bundle_files = Vec::new();
    collect_files_sorted(bundle_dir, bundle_dir, &mut bundle_files)?;
    let mut work_files = Vec::new();
    collect_files_sorted(work, work, &mut work_files)?;
    let work_paths: std::collections::HashMap<&str, &Path> = work_files
        .iter()
        .map(|(rel, path)| (rel.as_str(), path.as_path()))
        .collect();
    let mut cmp = WorkspaceComparison::default();
    for (rel, bundle_file) in &bundle_files {
        match compare_with_bundle_file(bundle_file, work_paths.get(rel.as_str()).copied())? {
            FileMatch::Identical => cmp.identical += 1,
            FileMatch::Extended => cmp.extended.push(rel.clone()),
            FileMatch::Changed => cmp.changed.push(rel.clone()),
            FileMatch::Missing => cmp.missing.push(rel.clone()),
        }
    }
    let bundle_names: std::collections::HashSet<&str> =
        bundle_files.iter().map(|(rel, _)| rel.as_str()).collect();
    cmp.only_in_workspace = work_files
        .iter()
        .filter(|(rel, _)| !bundle_names.contains(rel.as_str()))
        .count();
    Ok(cmp)
}

type WorkspaceFingerprint = Vec<(String, u64, Option<std::time::SystemTime>)>;

/// Path, length and modification time of every file the copy step would take.
fn workspace_fingerprint(dir: &Path) -> Result<WorkspaceFingerprint> {
    let mut files = Vec::new();
    collect_files_sorted(dir, dir, &mut files)?;
    files
        .into_iter()
        .map(|(rel, path)| -> Result<(String, u64, Option<std::time::SystemTime>)> {
            let meta = fs::symlink_metadata(path)?;
            Ok((rel, meta.len(), meta.modified().ok()))
        })
        .collect()
}

fn copy_workspace(src: &Path, dst: &Path) -> Result<()> {
    let mut files = Vec::new();
    collect_files_sorted(src, src, &mut files)?;
    fs::create_dir_all(dst)?;
    for (rel, path) in files {
        let out = dst.join(sanitize_relative_path(&rel)?);
        if let Some(parent) = out.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(path, out)?;
    }
    Ok(())
}

/// A private staging directory, removed when dropped.
struct StagingDir(PathBuf);

impl Drop for StagingDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProcessState {
    #[cfg_attr(not(any(unix, windows)), allow(dead_code))]
    Running,
    #[cfg_attr(not(any(unix, windows)), allow(dead_code))]
    NotRunning,
    /// No process check exists on this platform, or the check itself failed.
    #[cfg_attr(unix, allow(dead_code))]
    Unknown,
}

impl ProcessState {
    fn label(self) -> &'static str {
        match self {
            ProcessState::Running => "running",
            ProcessState::NotRunning => "not running",
            ProcessState::Unknown => "state unknown",
        }
    }
}

#[cfg(unix)]
fn process_state(pid: u64) -> ProcessState {
    unsafe extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    const EPERM: i32 = 1;
    let Ok(raw) = i32::try_from(pid) else {
        return ProcessState::NotRunning;
    };
    if raw <= 0 || pid == u64::from(std::process::id()) {
        return ProcessState::NotRunning;
    }
    // Signal 0 sends nothing; it only checks that the process exists.
    // SAFETY: `raw > 0` targets a specific PID and signal 0 performs only an existence check.
    if unsafe { kill(raw, 0) } == 0 {
        return ProcessState::Running;
    }
    // EPERM: the process exists but belongs to another user.
    if std::io::Error::last_os_error().raw_os_error() == Some(EPERM) {
        ProcessState::Running
    } else {
        ProcessState::NotRunning
    }
}

#[cfg(windows)]
fn process_state(pid: u64) -> ProcessState {
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const STILL_ACTIVE: u32 = 259;
    const ERROR_ACCESS_DENIED: i32 = 5;
    const ERROR_INVALID_PARAMETER: i32 = 87;

    unsafe extern "system" {
        fn OpenProcess(
            dw_desired_access: u32,
            b_inherit_handle: i32,
            dw_process_id: u32,
        ) -> *mut std::ffi::c_void;
        fn GetExitCodeProcess(h_process: *mut std::ffi::c_void, lp_exit_code: *mut u32) -> i32;
        fn CloseHandle(h_object: *mut std::ffi::c_void) -> i32;
    }

    let Ok(raw) = u32::try_from(pid) else {
        return ProcessState::NotRunning;
    };
    if raw == 0 || pid == u64::from(std::process::id()) {
        return ProcessState::NotRunning;
    }
    // SAFETY: `OpenProcess` with `PROCESS_QUERY_LIMITED_INFORMATION` takes value arguments and
    // returns NULL on error (checked immediately below).
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, raw) };
    if handle.is_null() {
        return match std::io::Error::last_os_error().raw_os_error() {
            // No process has this id.
            Some(ERROR_INVALID_PARAMETER) => ProcessState::NotRunning,
            // The process exists but belongs to another user or is protected.
            Some(ERROR_ACCESS_DENIED) => ProcessState::Running,
            _ => ProcessState::Unknown,
        };
    }
    let mut exit_code = 0u32;
    // SAFETY: `handle` is a non-null process handle returned by `OpenProcess` and `&mut exit_code`
    // is a valid aligned `u32` out-parameter.
    let queried = unsafe { GetExitCodeProcess(handle, &mut exit_code) };
    // SAFETY: `handle` is a valid non-null handle owned by this function and closed exactly once.
    unsafe {
        CloseHandle(handle);
    }
    if queried == 0 {
        ProcessState::Unknown
    } else if exit_code == STILL_ACTIVE {
        // A process that exited with code 259 also reads as running; that only refuses.
        ProcessState::Running
    } else {
        ProcessState::NotRunning
    }
}

#[cfg(not(any(unix, windows)))]
fn process_state(_pid: u64) -> ProcessState {
    ProcessState::Unknown
}

/// The writer process id in a legacy workspace name, `<work_prefix><pid>.<seq>`.
fn legacy_workspace_pid(name: &str, work_prefix: &str) -> Option<u64> {
    let (pid, seq) = name.strip_prefix(work_prefix)?.split_once('.')?;
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if !digits(pid) || !digits(seq) {
        return None;
    }
    pid.parse().ok()
}

/// The lock sidecar path `LockedBundle::acquire` uses for `target` (an absolute path).
fn sidecar_path(target: &Path) -> Option<PathBuf> {
    let name = target.file_name()?;
    let mut sidecar = std::ffi::OsString::from(".");
    if target
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("tdb"))
    {
        sidecar.push(target.file_stem().unwrap_or(name));
        sidecar.push(".tdb");
    } else {
        sidecar.push(name);
    }
    sidecar.push(".lock");
    Some(target.with_file_name(sidecar))
}

/// The `pid=<N>` an older native release recorded in the lock sidecar, if any. Read before the
/// lock is taken: on Windows the lock covers the bytes this reads.
fn sidecar_pid(target: &Path) -> Result<Option<(PathBuf, u64)>> {
    let Some(path) = sidecar_path(target) else {
        return Ok(None);
    };
    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.is_file() => {}
        // A missing sidecar records nothing; acquire refuses any other kind of entry.
        _ => return Ok(None),
    }
    let mut buf = Vec::new();
    File::open(&path)?.take(4096).read_to_end(&mut buf)?;
    let text = String::from_utf8_lossy(&buf);
    let pid = text
        .split(|c: char| c.is_whitespace() || c == ',' || c == ';')
        .find_map(|token| token.strip_prefix("pid="))
        .and_then(|value| value.parse::<u64>().ok());
    Ok(pid.map(|pid| (path, pid)))
}

/// The entry in `parent` that is the same directory as `real_dir` (a canonical path), if any.
/// Only entries whose name starts with `work_prefix` in any letter case are resolved.
fn workspace_sibling(parent: &Path, work_prefix: &str, real_dir: &Path) -> Result<Option<PathBuf>> {
    let prefix = work_prefix.to_ascii_lowercase();
    for entry in fs::read_dir(parent)? {
        let entry = entry?;
        let candidate = entry
            .file_name()
            .to_str()
            .is_some_and(|n| n.to_ascii_lowercase().starts_with(&prefix));
        if candidate
            && entry.file_type()?.is_dir()
            && fs::canonicalize(entry.path()).is_ok_and(|p| p.as_path() == real_dir)
        {
            return Ok(Some(entry.path()));
        }
    }
    Ok(None)
}

/// Check that `dir` is a workspace directory and that no older client it names is running.
/// Returns the directory to use from here on and whether it is in the bundle's recovery
/// namespace (`.<stem>.tdb.work.*` beside it, as the directory listing of an open sees it).
/// Real paths are compared, so `..` components, a symlinked parent or another letter case on a
/// case-insensitive volume name the same directory and get the same checks.
fn check_workspace(
    bundle: &LockedBundle,
    dir: &Path,
    sidecar: Option<&(PathBuf, u64)>,
) -> Result<(PathBuf, bool)> {
    let meta = match fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(refused("workspace_missing", format!("'{}' does not exist", dir.display())));
        }
        Err(e) => return Err(e.into()),
    };
    if !meta.is_dir() {
        return Err(refused(
            "not_a_directory",
            format!("'{}' is not a directory", dir.display()),
        ));
    }
    let real_dir = fs::canonicalize(dir)?;
    let parent = bundle.target().parent().expect("absolute bundle path");
    let real_bundle = fs::canonicalize(parent)?
        .join(bundle.target().file_name().expect("bundle file name"));
    if real_bundle.starts_with(&real_dir) {
        return Err(refused(
            "not_a_workspace",
            format!("'{}' contains the bundle {}", dir.display(), bundle.display_target_label()),
        ));
    }
    let work_prefix = bundle.workspace_prefix("work");
    let (dir, in_namespace) = match workspace_sibling(parent, &work_prefix, &real_dir)? {
        Some(entry) => {
            let in_namespace = entry
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(&work_prefix));
            (entry, in_namespace)
        }
        None => (real_dir, false),
    };
    // A legacy name records its writer wherever the directory now is: a moved directory can
    // still be written through descriptors the older client holds.
    let name = dir.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let named_pid = legacy_workspace_pid(name, &work_prefix).or_else(|| {
        legacy_workspace_pid(&name.to_ascii_lowercase(), &work_prefix.to_ascii_lowercase())
    });
    let mut pids: Vec<(String, u64, Option<&Path>)> = Vec::new();
    if let Some(pid) = named_pid {
        pids.push((format!("the workspace name '{name}'"), pid, None));
    }
    if let Some((path, pid)) = sidecar {
        pids.push((
            format!("the lock sidecar '{}'", bundle.display_entry(path).display()),
            *pid,
            Some(path.as_path()),
        ));
    }
    for (source, pid, sidecar_path) in pids {
        // Earlier native releases leave their pid in the sidecar after close, and the system
        // may have given that id to an unrelated process since.
        let stale_hint = sidecar_path
            .map(|path| {
                format!(
                    "; if process {pid} is not a TrajectDB client, the record is stale: with no client open, remove the pid= line from '{}' and retry",
                    bundle.display_entry(path).display()
                )
            })
            .unwrap_or_default();
        match process_state(pid) {
            ProcessState::NotRunning => {}
            ProcessState::Running => {
                return Err(refused(
                    "older_client_running",
                    format!(
                        "process {pid} named by {source} is running; stop every older TrajectDB client that may write to '{}', then retry{stale_hint}",
                        bundle.display_entry(&dir).display()
                    ),
                ));
            }
            ProcessState::Unknown => {
                return Err(refused(
                    "older_client_state_unknown",
                    format!("cannot check whether process {pid} named by {source} is running{stale_hint}"),
                ));
            }
        }
    }
    Ok((dir, in_namespace))
}

/// Refuse to adopt while another `.<stem>.tdb.work.*` directory sits beside the bundle: the next
/// open would replay a current-build workspace and pack it over the adopted bundle, or refuse
/// because several remain. `dir` is the directory `check_workspace` returned.
fn refuse_other_workspaces(bundle: &LockedBundle, dir: &Path) -> Result<()> {
    let work_prefix = bundle.workspace_prefix("work");
    let mut others = Vec::new();
    for entry in fs::read_dir(bundle.target().parent().expect("absolute bundle path"))? {
        let entry = entry?;
        if entry.file_type()?.is_dir()
            && entry.file_name().to_str().is_some_and(|n| n.starts_with(&work_prefix))
            && entry.path().as_path() != dir
        {
            others.push(bundle.display_entry(&entry.path()).display().to_string());
        }
    }
    if others.is_empty() {
        return Ok(());
    }
    others.sort();
    Err(refused(
        "other_workspaces_present",
        format!(
            "{} also beside {}; set each one aside with `--discard` (it is renamed, not deleted), then retry adopting '{}'",
            name_list(&others),
            bundle.display_target_label(),
            bundle.display_entry(dir).display()
        ),
    ))
}

/// Report the bundle, its lock sidecar and every `.<stem>.tdb.work.*` workspace beside it, with
/// how each workspace compares with the bundle. Changes neither the bundle nor any workspace; it
/// only takes the bundle lock (creating the sidecar if it is missing) and unpacks the bundle
/// into a private staging directory that it removes.
pub fn inspect_workspaces(target: &Path) -> Result<String> {
    let canon_target = canonicalize_bundle_target(target)?;
    // Read the sidecar first (the lock covers it on Windows), but report a live holder before
    // any read error.
    let sidecar = sidecar_pid(&canon_target);
    let bundle = LockedBundle::acquire(target, None)?;
    let sidecar = sidecar?;
    let mut lines = Vec::new();
    let bundle_copy = StagingDir(bundle.private_workspace());
    fs::create_dir(&bundle_copy.0)?;
    if bundle.target().try_exists()? {
        let stats = unpack_into(bundle.target(), &bundle_copy.0, false)?;
        lines.push(format!(
            "bundle: {} ({} files, blake3 {})",
            bundle.display_target_unquoted(),
            stats.file_count,
            stats.blake3_hex
        ));
    } else {
        lines.push(format!("bundle: {} (absent)", bundle.display_target_unquoted()));
    }
    match &sidecar {
        Some((path, pid)) => lines.push(format!(
            "lock sidecar: {} records process {pid} ({})",
            bundle.display_entry(path).display(),
            process_state(*pid).label()
        )),
        None => lines.push("lock sidecar: records no process".to_string()),
    }
    let work_prefix = bundle.workspace_prefix("work");
    let mut workspaces = Vec::new();
    for entry in fs::read_dir(bundle.target().parent().expect("absolute bundle path"))? {
        let entry = entry?;
        if entry.file_type()?.is_dir()
            && entry.file_name().to_str().is_some_and(|n| n.starts_with(&work_prefix))
        {
            workspaces.push(entry.path());
        }
    }
    workspaces.sort();
    if workspaces.is_empty() {
        lines.push("workspaces: none".to_string());
    }
    for dir in workspaces {
        lines.push(format!("workspace: {}", bundle.display_entry(&dir).display()));
        let name = dir.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if let Some(pid) = legacy_workspace_pid(name, &work_prefix) {
            lines.push(format!("  writer process {pid} ({})", process_state(pid).label()));
        }
        let cmp = compare_workspace_with_bundle(&bundle_copy.0, &dir)?;
        lines.push(format!("  compared with the bundle: {}", cmp.summary()));
        match cmp.refusal() {
            Some((check, detail)) => {
                lines.push(format!("  --adopt would refuse ({check}): {detail}"));
            }
            None => lines.push(
                "  content check for --adopt: passed (the process and write checks run when adopting)"
                    .to_string(),
            ),
        }
    }
    Ok(lines.join("\n"))
}

/// Pack a workspace that an open refuses into the bundle, after verifying it:
/// - no older client named by the workspace name or the lock sidecar is running;
/// - no other `.<stem>.tdb.work.*` directory sits beside the bundle;
/// - every bundle file is present in the workspace, byte-identical or extended;
/// - nothing in the workspace changes for `settle` and while it is checked and copied;
/// - a copy of the workspace opens, replays its WAL and flushes.
///
/// The workspace itself is never modified. A workspace in the recovery namespace is renamed to
/// `.<stem>.tdb.recovered-legacy.<id>` after the bundle is replaced; one elsewhere is left in
/// place. On any refusal the bundle and the workspace are unchanged and the error names the check.
pub fn adopt_legacy_workspace(
    target: &Path,
    dir: &Path,
    settle: std::time::Duration,
) -> Result<String> {
    let canon_target = canonicalize_bundle_target(target)?;
    let dir = std::path::absolute(dir)?;
    // Read the sidecar first (the lock covers it on Windows), but report a live holder before
    // any read error.
    let sidecar = sidecar_pid(&canon_target);
    let bundle = LockedBundle::acquire(target, None)?;
    let sidecar = sidecar?;
    let (dir, in_namespace) = check_workspace(&bundle, &dir, sidecar.as_ref())?;
    refuse_other_workspaces(&bundle, &dir)?;
    let before = workspace_fingerprint(&dir)?;
    std::thread::sleep(settle);

    let bundle_copy = StagingDir(bundle.private_workspace());
    fs::create_dir(&bundle_copy.0)?;
    if bundle.target().try_exists()? {
        unpack_into(bundle.target(), &bundle_copy.0, false)?;
    }
    let cmp = compare_workspace_with_bundle(&bundle_copy.0, &dir)?;
    if let Some((check, detail)) = cmp.refusal() {
        return Err(refused(
            check,
            format!(
                "{detail} ({}); '{}' and {} are unchanged",
                cmp.summary(),
                bundle.display_entry(&dir).display(),
                bundle.display_target_label()
            ),
        ));
    }

    let staged = StagingDir(bundle.private_workspace());
    copy_workspace(&dir, &staged.0)?;
    if workspace_fingerprint(&dir)? != before {
        return Err(refused(
            "workspace_not_quiescent",
            format!(
                "files in '{}' changed while it was checked; stop every client that may write to it, then retry",
                bundle.display_entry(&dir).display()
            ),
        ));
    }
    // Replay the copy's WAL and flush it, as an open does for a current-build workspace.
    let replayed = (|| -> Result<()> {
        let db = crate::engine::TrajectDb::open_path(&staged.0)?;
        db.flush()?;
        db.custom_tables().flush_all()?;
        Ok(())
    })();
    if let Err(e) = replayed {
        return Err(refused(
            "workspace_does_not_open",
            format!(
                "a copy of '{}' failed to open: {e}",
                bundle.display_entry(&dir).display()
            ),
        ));
    }
    let stats = bundle.pack(&staged.0)?;
    let kept = if in_namespace {
        let kept = dir.with_file_name(format!(
            "{}{}",
            bundle.workspace_prefix("recovered-legacy"),
            crate::model::ids::SpanId::new_random().to_hex()
        ));
        fs::rename(&dir, &kept)?;
        sync_bundle_dir(bundle.target().parent().expect("absolute bundle path"))?;
        kept
    } else {
        dir.clone()
    };
    Ok(format!(
        "Adopted '{}' into {} ({} files, blake3 {}; {}). The workspace is kept at '{}'.",
        bundle.display_entry(&dir).display(),
        bundle.display_target_label(),
        stats.file_count,
        stats.blake3_hex,
        cmp.summary(),
        bundle.display_entry(&kept).display()
    ))
}

/// Move a workspace out of the bundle's recovery namespace so the bundle opens without it. The
/// directory is renamed to `.<stem>.tdb.discarded.<id>` beside the bundle and nothing is
/// deleted. Refused while an older client it names is running.
pub fn set_aside_workspace(target: &Path, dir: &Path) -> Result<PathBuf> {
    let canon_target = canonicalize_bundle_target(target)?;
    let dir = std::path::absolute(dir)?;
    // Read the sidecar first (the lock covers it on Windows), but report a live holder before
    // any read error.
    let sidecar = sidecar_pid(&canon_target);
    let bundle = LockedBundle::acquire(target, None)?;
    let sidecar = sidecar?;
    let (dir, in_namespace) = check_workspace(&bundle, &dir, sidecar.as_ref())?;
    if !in_namespace {
        return Err(refused(
            "not_in_recovery_namespace",
            format!(
                "'{}' is not a '{}*' directory beside {}",
                bundle.display_entry(&dir).display(),
                bundle.workspace_prefix("work"),
                bundle.display_target_label()
            ),
        ));
    }
    let moved = dir.with_file_name(format!(
        "{}{}",
        bundle.workspace_prefix("discarded"),
        crate::model::ids::SpanId::new_random().to_hex()
    ));
    fs::rename(&dir, &moved)?;
    sync_bundle_dir(bundle.target().parent().expect("absolute bundle path"))?;
    Ok(bundle.display_entry(&moved))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ids::SpanId;

    #[test]
    fn test_tdb1_pack_unpack_blake3_and_tamper_rejection() {
        let root = std::env::temp_dir().join(format!("tdb_bundle_{}", SpanId::new_random().to_hex()));
        let src = root.join("src_db");
        let dst = root.join("dst_db");
        let tdb = root.join("agent.tdb");
        fs::create_dir_all(src.join("segments")).unwrap();
        fs::write(src.join("MANIFEST"), b"seg=seg_00000001.tseg\n").unwrap();
        fs::write(
            src.join("segments").join("seg_00000001.tseg"),
            b"repetitive agent telemetry payload ".repeat(500),
        )
        .unwrap();

        let pstats = pack_dir_to_tdb(&src, &tdb).unwrap();
        assert_eq!(pstats.file_count, 2);
        assert!(pstats.ratio > 5.0, "expected strong compression ratio, got {}", pstats.ratio);

        let ustats = unpack_tdb_to_dir(&tdb, &dst).unwrap();
        assert_eq!(ustats.file_count, 2);
        assert_eq!(ustats.blake3_hex, pstats.blake3_hex);
        assert_eq!(
            fs::read(src.join("segments").join("seg_00000001.tseg")).unwrap(),
            fs::read(dst.join("segments").join("seg_00000001.tseg")).unwrap()
        );

        // Flip 1 byte -> BLAKE3 tamper detection MUST reject!
        let mut raw = fs::read(&tdb).unwrap();
        raw[TDB1_HEADER_BYTES] ^= 0xFF;
        fs::write(&tdb, raw).unwrap();
        let dst_tampered = root.join("dst_tampered");
        assert!(unpack_tdb_to_dir(&tdb, &dst_tampered).is_err());

        let _ = fs::remove_dir_all(&root);
    }

    /// Archive entries as `(path, data)`.
    type Entries<'a> = &'a [(&'a str, &'a [u8])];

    /// A `.tdb` file with a valid digest whose header claims `file_count` entries.
    fn craft_tdb(file_count: u32, entries: Entries<'_>) -> Vec<u8> {
        let mut raw = Vec::new();
        for (path, data) in entries {
            raw.extend_from_slice(&(path.len() as u16).to_le_bytes());
            raw.extend_from_slice(path.as_bytes());
            raw.extend_from_slice(&(data.len() as u64).to_le_bytes());
            raw.extend_from_slice(data);
        }
        let compressed = if raw.is_empty() {
            Vec::new()
        } else {
            zstd::bulk::compress(&raw, 1).unwrap()
        };
        let mut out = Vec::new();
        out.extend_from_slice(TDB1_MAGIC);
        out.extend_from_slice(&TDB1_VERSION.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&file_count.to_le_bytes());
        out.extend_from_slice(&(raw.len() as u64).to_le_bytes());
        out.extend_from_slice(&(compressed.len() as u64).to_le_bytes());
        out.extend_from_slice(&compressed);
        let mut hasher = Blake3Hasher::new();
        hasher.update(&out);
        let digest = hasher.finalize();
        out.extend_from_slice(&digest);
        out.extend_from_slice(TDB1_MAGIC);
        out
    }

    #[test]
    fn test_unpack_refuses_entry_count_the_payload_cannot_hold() {
        let root = recover_root("entry_count");
        let tdb = root.join("crafted.tdb");
        // One 12-byte entry: the payload has room for one entry, never two.
        let one: Entries<'_> = &[("a", b"x")];
        let cases: [(u32, Entries<'_>); 4] =
            [(u32::MAX, one), (2, one), (u32::MAX, &[]), (1, &[])];
        for (i, (count, entries)) in cases.into_iter().enumerate() {
            let bytes = craft_tdb(count, entries);
            assert!(bytes.len() < 128, "the crafted file must stay tiny");
            fs::write(&tdb, bytes).unwrap();
            let dst = root.join(format!("dst_{i}"));
            match unpack_tdb_to_dir(&tdb, &dst) {
                Err(DbError::Corruption(msg)) => {
                    assert!(msg.contains(&format!("claims {count} entries")), "{msg}")
                }
                other => panic!("count {count} must be refused as corruption, got {other:?}"),
            }
            assert!(!dst.exists(), "a refused header must not create the destination");
        }

        // The same bytes with a true count unpack.
        fs::write(&tdb, craft_tdb(1, one)).unwrap();
        let dst = root.join("dst_ok");
        assert_eq!(unpack_tdb_to_dir(&tdb, &dst).unwrap().file_count, 1);
        assert_eq!(fs::read(dst.join("a")).unwrap(), b"x");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_unpack_refuses_duplicate_archive_path() {
        let root = recover_root("dup_unpack");
        let tdb = root.join("crafted.tdb");
        fs::write(
            &tdb,
            craft_tdb(3, &[("d/a", b"first"), ("d/b", b"other"), ("d/a", b"second")]),
        )
        .unwrap();
        let dst = root.join("dst");
        match unpack_tdb_to_dir(&tdb, &dst) {
            Err(DbError::Corruption(msg)) => {
                assert!(msg.contains("duplicate path in .tdb archive: 'd/a'"), "{msg}")
            }
            other => panic!("a duplicate path must be refused, got {other:?}"),
        }
        assert_eq!(
            fs::read(dst.join("d").join("a")).unwrap(),
            b"first",
            "a duplicate entry must not replace the first copy"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_pack_refuses_two_files_under_one_archive_path() {
        let entry = |rel: &str, path: &str| (rel.to_string(), PathBuf::from(path));
        refuse_duplicate_paths(&[]).unwrap();
        refuse_duplicate_paths(&[entry("a", "/s/a"), entry("b", "/s/b")]).unwrap();
        match refuse_duplicate_paths(&[entry("a", "/s/a1"), entry("a", "/s/a2")]) {
            Err(DbError::InvalidArgument(msg)) => {
                assert!(msg.contains("/s/a1") && msg.contains("/s/a2"), "{msg}")
            }
            other => panic!("a shared archive path must be refused, got {other:?}"),
        }
    }

    // Linux only: APFS and NTFS cannot store these names.
    #[cfg(target_os = "linux")]
    #[test]
    fn test_pack_refuses_non_utf8_name_and_keeps_prior_bundle() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let (root, src, tdb) = synthetic_bundle("non_utf8");
        let before = fs::read(&tdb).unwrap();
        // Both names become the same text once their invalid byte is replaced.
        fs::write(src.join(OsStr::from_bytes(b"seg_\xfe.tseg")), b"one").unwrap();
        fs::write(src.join(OsStr::from_bytes(b"seg_\xff.tseg")), b"two").unwrap();
        match pack_dir_to_tdb(&src, &tdb) {
            Err(DbError::InvalidArgument(msg)) => {
                assert!(msg.contains("not valid UTF-8"), "{msg}")
            }
            other => panic!("a non-UTF-8 name must be refused, got {other:?}"),
        }
        assert_eq!(fs::read(&tdb).unwrap(), before, "a refused pack must keep the prior bundle");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_pack_temp_file_is_always_new() {
        let root = recover_root("pack_temp");
        let tdb = root.join("agent.tdb");
        let named = |n: u64| root.join(format!("agent.tdb.tmp.{}.{n}", std::process::id()));
        fs::write(named(0), b"left by an earlier process").unwrap();
        let outside = root.join("outside");
        fs::write(&outside, b"unrelated file").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, named(1)).unwrap();
        #[cfg(not(unix))]
        fs::write(named(1), b"left by an earlier process").unwrap();

        let (path, mut file) = create_pack_temp(&tdb, &AtomicU64::new(0)).unwrap();
        file.write_all(b"new bundle").unwrap();
        drop(file);
        assert_eq!(path, named(2));
        assert_eq!(fs::read(&path).unwrap(), b"new bundle");
        assert_eq!(fs::read(named(0)).unwrap(), b"left by an earlier process");
        assert!(named(1).symlink_metadata().is_ok());
        assert_eq!(fs::read(&outside).unwrap(), b"unrelated file");
        let _ = fs::remove_dir_all(&root);
    }

    /// runs the flock branch on Unix and the LockFileEx branch on Windows.
    #[cfg(any(unix, windows))]
    #[test]
    fn test_locked_bundle_os_lock_excludes_second_handle_and_keeps_sidecar() {
        let root = std::env::temp_dir().join(format!("tdb_bundle_lock_{}", SpanId::new_random().to_hex()));
        fs::create_dir_all(&root).unwrap();
        let tdb = root.join("held.tdb");
        let sidecar = root.join(".held.tdb.lock");
        // Earlier releases leave PID diagnostics behind. Only a live OS lock may block.
        fs::write(&sidecar, b"pid=4294967295\n").unwrap();

        let first = LockedBundle::acquire(&tdb, None).unwrap();
        // Each acquire opens its own descriptor (Unix) or handle (Windows), so
        // the OS lock rejects a second holder even inside one process.
        match LockedBundle::acquire(&tdb, None) {
            Ok(_) => panic!("a second acquire must fail while the first lock is held"),
            Err(err) => assert!(err.to_string().contains("already locked"), "{err}"),
        }
        drop(first);
        assert!(sidecar.is_file(), "releasing the lock must never unlink the sidecar");
        let again = LockedBundle::acquire(&tdb, None).unwrap();
        drop(again);

        let _ = fs::remove_dir_all(&root);
    }

    fn recover_root(tag: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("tdb_recover_{tag}_{}", SpanId::new_random().to_hex()));
        fs::create_dir_all(&root).unwrap();
        root
    }

    /// A bundle at `<root>/agent.tdb` packed from a two-file directory, and that directory.
    fn synthetic_bundle(tag: &str) -> (PathBuf, PathBuf, PathBuf) {
        let root = recover_root(tag);
        let src = root.join("src");
        fs::create_dir_all(src.join("segments")).unwrap();
        fs::write(src.join("MANIFEST"), b"seg=seg_00000001.tseg\n").unwrap();
        fs::write(src.join("segments").join("seg_00000001.tseg"), b"segment payload ".repeat(64)).unwrap();
        let tdb = root.join("agent.tdb");
        pack_dir_to_tdb(&src, &tdb).unwrap();
        (root, src, tdb)
    }

    fn entries_with_prefix(dir: &Path, prefix: &str) -> Vec<PathBuf> {
        let mut found: Vec<PathBuf> = fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_str().is_some_and(|n| n.starts_with(prefix)))
            .map(|e| e.path())
            .collect();
        found.sort();
        found
    }

    #[test]
    fn test_workspace_comparison_classifies_each_bundle_file() {
        let root = recover_root("compare");
        let bundle = root.join("bundle");
        let work = root.join("work");
        fs::create_dir_all(&bundle).unwrap();
        fs::create_dir_all(&work).unwrap();
        type Case<'a> = (&'a str, &'a [u8], Option<&'a [u8]>);
        let cases: [Case<'_>; 5] = [
            ("same", &b"abc"[..], Some(&b"abc"[..])),
            ("grown", &b"abc"[..], Some(&b"abcdef"[..])),
            ("edited", &b"abc"[..], Some(&b"abd"[..])),
            ("truncated", &b"abcdef"[..], Some(&b"abc"[..])),
            ("gone", &b"abc"[..], None),
        ];
        for (name, in_bundle, in_work) in cases {
            fs::write(bundle.join(name), in_bundle).unwrap();
            if let Some(bytes) = in_work {
                fs::write(work.join(name), bytes).unwrap();
            }
        }
        fs::write(work.join("new"), b"x").unwrap();

        let cmp = compare_workspace_with_bundle(&bundle, &work).unwrap();
        assert_eq!(cmp.identical, 1);
        assert_eq!(cmp.extended, vec!["grown".to_string()]);
        assert_eq!(cmp.changed, vec!["edited".to_string(), "truncated".to_string()]);
        assert_eq!(cmp.missing, vec!["gone".to_string()]);
        assert_eq!(cmp.only_in_workspace, 1);
        let (check, detail) = cmp.refusal().expect("a missing file is refused");
        assert_eq!(check, "bundle_file_missing");
        assert!(detail.contains("gone"), "{detail}");

        fs::write(work.join("gone"), b"abc").unwrap();
        let cmp = compare_workspace_with_bundle(&bundle, &work).unwrap();
        let (check, detail) = cmp.refusal().expect("a changed file is refused");
        assert_eq!(check, "bundle_file_changed");
        assert!(detail.contains("edited") && detail.contains("truncated"), "{detail}");

        fs::write(work.join("edited"), b"abc").unwrap();
        fs::write(work.join("truncated"), b"abcdefgh").unwrap();
        let cmp = compare_workspace_with_bundle(&bundle, &work).unwrap();
        assert!(cmp.refusal().is_none(), "{}", cmp.summary());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_older_client_process_ids_are_parsed() {
        let prefix = ".agent.tdb.work.";
        assert_eq!(legacy_workspace_pid(".agent.tdb.work.123.0", prefix), Some(123));
        assert_eq!(legacy_workspace_pid(".agent.tdb.work.ready-v1.0123456789abcdef", prefix), None);
        assert_eq!(legacy_workspace_pid(".agent.tdb.work.12x.0", prefix), None);
        assert_eq!(legacy_workspace_pid(".agent.tdb.work.123", prefix), None);
        assert_eq!(legacy_workspace_pid(".other.tdb.work.123.0", prefix), None);

        let root = recover_root("sidecar");
        let tdb = root.join("agent.tdb");
        assert!(sidecar_pid(&tdb).unwrap().is_none(), "no sidecar records no process");
        fs::write(root.join(".agent.tdb.lock"), b"pid=4242\n").unwrap();
        assert_eq!(sidecar_pid(&tdb).unwrap().map(|(_, pid)| pid), Some(4242));
        fs::write(root.join(".agent.tdb.lock"), b"").unwrap();
        assert!(sidecar_pid(&tdb).unwrap().is_none(), "an empty sidecar records no process");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_adopt_refuses_incomplete_or_edited_workspace_and_changes_nothing() {
        let (root, src, tdb) = synthetic_bundle("refuse");
        let saved = fs::read(&tdb).unwrap();

        // A partial unpack: the segment never arrived.
        let partial = root.join(".agent.tdb.work.partial");
        fs::create_dir(&partial).unwrap();
        fs::copy(src.join("MANIFEST"), partial.join("MANIFEST")).unwrap();
        let err = adopt_legacy_workspace(&tdb, &partial, std::time::Duration::ZERO)
            .unwrap_err()
            .to_string();
        assert!(err.contains("bundle_file_missing"), "{err}");
        assert!(err.contains("segments/seg_00000001.tseg"), "{err}");
        assert_eq!(fs::read(&tdb).unwrap(), saved, "the bundle must stay byte-identical");
        assert!(partial.join("MANIFEST").is_file(), "the workspace must be kept as is");
        fs::remove_dir_all(&partial).unwrap();

        // A manifest rewritten after the unpack.
        let edited = root.join(".agent.tdb.work.edited");
        fs::create_dir_all(edited.join("segments")).unwrap();
        fs::write(edited.join("MANIFEST"), b"seg=seg_00000002.tseg\n").unwrap();
        fs::copy(
            src.join("segments").join("seg_00000001.tseg"),
            edited.join("segments").join("seg_00000001.tseg"),
        )
        .unwrap();
        let err = adopt_legacy_workspace(&tdb, &edited, std::time::Duration::ZERO)
            .unwrap_err()
            .to_string();
        assert!(err.contains("bundle_file_changed") && err.contains("MANIFEST"), "{err}");
        assert_eq!(fs::read(&tdb).unwrap(), saved, "the bundle must stay byte-identical");
        assert_eq!(fs::read(edited.join("MANIFEST")).unwrap(), b"seg=seg_00000002.tseg\n");
        assert!(
            entries_with_prefix(&root, ".agent.tdb.tmp.").is_empty(),
            "no staging directory may be left behind"
        );

        // A directory that holds the bundle is never a workspace.
        let err = adopt_legacy_workspace(&tdb, &root, std::time::Duration::ZERO)
            .unwrap_err()
            .to_string();
        assert!(err.contains("not_a_workspace"), "{err}");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_adopt_refuses_workspace_written_while_checked() {
        let (root, src, tdb) = synthetic_bundle("busy");
        let saved = fs::read(&tdb).unwrap();
        let busy = root.join(".agent.tdb.work.busy");
        copy_workspace(&src, &busy).unwrap();
        let writer_dir = busy.clone();
        let writer = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(300));
            fs::write(writer_dir.join("late-write"), b"x").unwrap();
        });
        let err = adopt_legacy_workspace(&tdb, &busy, std::time::Duration::from_millis(1500))
            .unwrap_err()
            .to_string();
        writer.join().unwrap();
        assert!(err.contains("workspace_not_quiescent"), "{err}");
        assert_eq!(fs::read(&tdb).unwrap(), saved, "the bundle must stay byte-identical");
        assert!(busy.join("late-write").is_file());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_discard_moves_workspace_out_of_recovery_namespace_without_deleting() {
        let (root, _src, tdb) = synthetic_bundle("discard");
        let saved = fs::read(&tdb).unwrap();
        let legacy = root.join(".agent.tdb.work.legacy");
        fs::create_dir(&legacy).unwrap();
        fs::write(legacy.join("unsaved"), b"rows").unwrap();

        let moved = set_aside_workspace(&tdb, &legacy).unwrap();
        assert!(!legacy.exists());
        let name = moved.file_name().unwrap().to_str().unwrap().to_string();
        assert!(name.starts_with(".agent.tdb.discarded."), "{name}");
        assert_eq!(fs::read(moved.join("unsaved")).unwrap(), b"rows", "nothing is deleted");
        assert_eq!(fs::read(&tdb).unwrap(), saved);
        // Nothing is left for an open to refuse.
        let bundle = LockedBundle::acquire(&tdb, None).unwrap();
        bundle.recover_orphan().unwrap();
        drop(bundle);

        let outside = root.join("elsewhere");
        fs::create_dir(&outside).unwrap();
        let err = set_aside_workspace(&tdb, &outside).unwrap_err().to_string();
        assert!(err.contains("not_in_recovery_namespace"), "{err}");
        assert!(outside.is_dir());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_adopt_verified_workspace_replaces_bundle_and_keeps_workspace() {
        let root = recover_root("adopt");
        let src = root.join("src");
        drop(crate::engine::TrajectDb::open_path(&src).unwrap());
        let tdb = root.join("agent.tdb");
        pack_dir_to_tdb(&src, &tdb).unwrap();
        let legacy = root.join(".agent.tdb.work.copy");
        unpack_tdb_to_dir(&tdb, &legacy).unwrap();
        fs::write(legacy.join("extra-file"), b"only in the workspace").unwrap();

        let report = adopt_legacy_workspace(&tdb, &legacy, std::time::Duration::ZERO).unwrap();
        assert!(report.starts_with("Adopted"), "{report}");
        assert!(!legacy.exists(), "the workspace leaves the recovery namespace");
        let kept = entries_with_prefix(&root, ".agent.tdb.recovered-legacy.");
        assert_eq!(kept.len(), 1, "the workspace is kept: {kept:?}");
        assert_eq!(fs::read(kept[0].join("extra-file")).unwrap(), b"only in the workspace");
        assert!(entries_with_prefix(&root, ".agent.tdb.tmp.").is_empty());

        let check = root.join("check");
        unpack_tdb_to_dir(&tdb, &check).unwrap();
        assert_eq!(fs::read(check.join("extra-file")).unwrap(), b"only in the workspace");
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn test_adopt_and_discard_refuse_while_a_named_older_client_runs() {
        // Process 1 always exists and stands in for a live older writer.
        assert_eq!(process_state(1), ProcessState::Running);
        assert_eq!(process_state(u64::from(u32::MAX)), ProcessState::NotRunning);

        let (root, src, tdb) = synthetic_bundle("live");
        let saved = fs::read(&tdb).unwrap();
        let live = root.join(".agent.tdb.work.1.0");
        copy_workspace(&src, &live).unwrap();
        let results = [
            adopt_legacy_workspace(&tdb, &live, std::time::Duration::ZERO).map(|_| ()),
            set_aside_workspace(&tdb, &live).map(|_| ()),
        ];
        for result in results {
            let err = result.unwrap_err().to_string();
            assert!(err.contains("older_client_running") && err.contains("process 1 "), "{err}");
            assert!(!err.contains("record is stale"), "a name is not a sidecar record: {err}");
        }
        assert!(live.is_dir());
        assert_eq!(fs::read(&tdb).unwrap(), saved);

        // A process id an older release recorded in the lock sidecar counts as well. The id may
        // since belong to an unrelated process, so the error says how to clear a stale record.
        let quiet = root.join(".agent.tdb.work.quiet");
        copy_workspace(&src, &quiet).unwrap();
        fs::write(root.join(".agent.tdb.lock"), b"pid=1\n").unwrap();
        let err = set_aside_workspace(&tdb, &quiet).unwrap_err().to_string();
        assert!(err.contains("older_client_running") && err.contains("lock sidecar"), "{err}");
        assert!(
            err.contains("the record is stale") && err.contains("remove the pid= line from"),
            "{err}"
        );
        assert!(quiet.is_dir());
        let _ = fs::remove_dir_all(&root);
    }

    /// A workspace named through `..` or a symlinked parent is the directory an open lists: the
    /// process in its name is checked, and `--discard` moves it out of the recovery namespace.
    #[cfg(unix)]
    #[test]
    fn test_workspace_spelled_through_dot_dot_or_symlink_gets_the_same_checks() {
        let (root, src, tdb) = synthetic_bundle("spelling");
        let saved = fs::read(&tdb).unwrap();
        fs::create_dir(root.join("sub")).unwrap();
        let link = root.join("link");
        std::os::unix::fs::symlink(&root, &link).unwrap();

        // Process 1 always exists and stands in for a live older writer.
        let live = root.join(".agent.tdb.work.1.0");
        copy_workspace(&src, &live).unwrap();
        for spelled in [
            root.join("sub").join("..").join(".agent.tdb.work.1.0"),
            link.join(".agent.tdb.work.1.0"),
        ] {
            let results = [
                adopt_legacy_workspace(&tdb, &spelled, std::time::Duration::ZERO).map(|_| ()),
                set_aside_workspace(&tdb, &spelled).map(|_| ()),
            ];
            for result in results {
                let err = result.unwrap_err().to_string();
                assert!(
                    err.contains("older_client_running") && err.contains("process 1 "),
                    "{}: {err}",
                    spelled.display()
                );
            }
        }
        assert!(live.is_dir());
        assert_eq!(fs::read(&tdb).unwrap(), saved);
        fs::remove_dir_all(&live).unwrap();

        let aside = root.join(".agent.tdb.work.aside");
        fs::create_dir(&aside).unwrap();
        let moved =
            set_aside_workspace(&tdb, &root.join("sub").join("..").join(".agent.tdb.work.aside"))
                .unwrap();
        assert!(!aside.exists(), "the directory leaves the recovery namespace");
        let name = moved.file_name().unwrap().to_str().unwrap().to_string();
        assert!(name.starts_with(".agent.tdb.discarded."), "{name}");
        assert_eq!(fs::read(&tdb).unwrap(), saved);
        let _ = fs::remove_dir_all(&root);
    }

    /// Adopting a workspace named through `..` renames it out of the recovery namespace, so the
    /// next open does not refuse it again.
    #[test]
    fn test_adopt_through_dot_dot_renames_the_workspace() {
        let root = recover_root("adopt_dotdot");
        let src = root.join("src");
        drop(crate::engine::TrajectDb::open_path(&src).unwrap());
        let tdb = root.join("agent.tdb");
        pack_dir_to_tdb(&src, &tdb).unwrap();
        let legacy = root.join(".agent.tdb.work.copy");
        unpack_tdb_to_dir(&tdb, &legacy).unwrap();
        fs::create_dir(root.join("sub")).unwrap();

        let spelled = root.join("sub").join("..").join(".agent.tdb.work.copy");
        let report = adopt_legacy_workspace(&tdb, &spelled, std::time::Duration::ZERO).unwrap();
        assert!(report.starts_with("Adopted"), "{report}");
        assert!(!legacy.exists(), "the workspace leaves the recovery namespace");
        assert_eq!(entries_with_prefix(&root, ".agent.tdb.recovered-legacy.").len(), 1);
        // Nothing is left for an open to refuse.
        let bundle = LockedBundle::acquire(&tdb, None).unwrap();
        bundle.recover_orphan().unwrap();
        drop(bundle);
        let _ = fs::remove_dir_all(&root);
    }

    /// `--adopt` refuses while another workspace sits beside the bundle: the next open would
    /// replay a current-build workspace and pack it over the adopted bundle.
    #[test]
    fn test_adopt_refuses_while_another_workspace_is_present() {
        let (root, src, tdb) = synthetic_bundle("others");
        let saved = fs::read(&tdb).unwrap();
        let legacy = root.join(".agent.tdb.work.copy");
        copy_workspace(&src, &legacy).unwrap();
        let ready = root.join(".agent.tdb.work.ready-v1.0123456789abcdef");
        fs::create_dir(&ready).unwrap();
        fs::write(ready.join("MANIFEST"), b"seg=seg_00000001.tseg\n").unwrap();

        let err = adopt_legacy_workspace(&tdb, &legacy, std::time::Duration::ZERO)
            .unwrap_err()
            .to_string();
        assert!(err.contains("other_workspaces_present"), "{err}");
        assert!(err.contains(".agent.tdb.work.ready-v1.0123456789abcdef"), "{err}");
        assert_eq!(fs::read(&tdb).unwrap(), saved, "the bundle must stay byte-identical");
        assert!(legacy.is_dir() && ready.is_dir(), "both workspaces are kept as they are");
        assert!(entries_with_prefix(&root, ".agent.tdb.tmp.").is_empty());
        assert!(entries_with_prefix(&root, ".agent.tdb.recovered-legacy.").is_empty());

        // `--discard` has no such condition: it only moves one directory aside.
        set_aside_workspace(&tdb, &ready).unwrap();
        assert!(!ready.exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(windows)]
    #[test]
    fn test_strip_verbatim_prefix_handles_safe_and_unsafe_paths() {
        assert_eq!(
            strip_verbatim_prefix(Path::new(r"\\?\C:\Users\runneradmin\run.tdb")),
            PathBuf::from(r"C:\Users\runneradmin\run.tdb")
        );
        assert_eq!(
            strip_verbatim_prefix(Path::new(r"\\?\UNC\server\share\dir\run.tdb")),
            PathBuf::from(r"\\server\share\dir\run.tdb")
        );
        assert_eq!(
            strip_verbatim_prefix(Path::new(r"C:\Users\RUNNER~1\run.tdb")),
            PathBuf::from(r"C:\Users\RUNNER~1\run.tdb")
        );
        // Reserved DOS names, trailing dots/spaces, and >= 260 UTF-16 code units stay verbatim.
        let reserved = Path::new(r"\\?\C:\dir\CON.tdb");
        assert_eq!(strip_verbatim_prefix(reserved), reserved);
        let trailing = Path::new(r"\\?\C:\dir\bad.\run.tdb");
        assert_eq!(strip_verbatim_prefix(trailing), trailing);
        let long = PathBuf::from(format!(r"\\?\C:\{}\run.tdb", "a".repeat(260)));
        assert_eq!(strip_verbatim_prefix(&long), long);
    }

    #[test]
    fn test_display_entry_and_target_label_preserve_given_path() {
        let given = Path::new("/tmp/short/run.tdb");
        let canon = Path::new("/tmp/long/run.tdb");
        assert_eq!(format_target_label(given, canon, true), "'/tmp/short/run.tdb'");
        assert_eq!(
            format_target_label(given, canon, false),
            "'/tmp/short/run.tdb' (resolved: '/tmp/long/run.tdb')"
        );
        assert_eq!(format_target_label(given, given, false), "'/tmp/short/run.tdb'");
    }

    #[cfg(windows)]
    #[test]
    fn test_windows_process_state_reports_live_and_exited_processes() {
        let mut child = std::process::Command::new("ping")
            .args(["-n", "30", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let pid = u64::from(child.id());
        assert_eq!(process_state(pid), ProcessState::Running);
        child.kill().unwrap();
        child.wait().unwrap();
        // `child` still holds its process handle, so the id cannot be reused yet.
        assert_eq!(process_state(pid), ProcessState::NotRunning);
        assert_eq!(process_state(u64::from(std::process::id())), ProcessState::NotRunning);
        drop(child);
    }
}
