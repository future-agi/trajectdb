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
    target: PathBuf,
    #[cfg(any(unix, windows))]
    _lock: File,
    #[cfg(not(any(unix, windows)))]
    lock_path: PathBuf,
}

impl LockedBundle {
    /// The Node SDK passes a duplicate of its open sidecar descriptor to each CLI invocation.
    /// Never unlink the sidecar or explicitly unlock the shared open file description on Unix:
    /// closing the last descriptor (including on process exit) releases the lock.
    pub fn acquire(target: &Path, inherited: Option<File>) -> Result<Self> {
        let target = std::path::absolute(target)?;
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
        let busy = || {
            DbError::Storage(format!(
                ".tdb file '{}' is already locked by another active handle (lock: {})",
                target.display(),
                lock_path.display()
            ))
        };
        if inherited.is_none()
            && let Some(parent) = target.parent()
        {
            fs::create_dir_all(parent)?;
        }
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
                    "wrong lock file for .tdb target '{}'",
                    target.display()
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
            Ok(Self { target, _lock: file })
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
                    "wrong lock file for .tdb target '{}'",
                    target.display()
                )));
            }

            let mut overlapped = Overlapped {
                internal: 0,
                internal_high: 0,
                offset: 0,
                offset_high: 0,
                h_event: std::ptr::null_mut(),
            };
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
            Ok(Self { target, _lock: file })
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
            Ok(Self { target, lock_path })
        }
    }

    pub(crate) fn target(&self) -> &Path {
        &self.target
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
    pub(crate) fn prepare_workspace(&self) -> Result<PathBuf> {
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
    pub(crate) fn retire_workspace(&self, work: &Path) -> Result<()> {
        let retired = self.private_workspace();
        fs::rename(work, &retired)?;
        sync_bundle_dir(self.target.parent().expect("absolute bundle path"))?;
        fs::remove_dir_all(retired)?;
        Ok(())
    }

    /// Recover a native writer that crashed before its final pack, whichever SDK opens next.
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
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ");
            return Err(DbError::Storage(format!(
                "multiple orphan .tdb work directories found for '{}': [{}]; resolve manually before reopening",
                tdb_path.display(),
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
                        "unverified .tdb workspace '{}': preserve and inspect it separately before reopening '{}'",
                        orphan_dir.display(), tdb_path.display()
                    )));
                }
                let recovered_db = crate::engine::TrajectDb::open_path(&orphan_dir)?;
                recovered_db.flush()?;
                recovered_db.custom_tables().flush_all()?;
                drop(recovered_db);
                self.pack(&orphan_dir).map_err(|e| {
                    DbError::Storage(format!("{e}. Recovery data retained at {}", orphan_dir.display()))
                })?;
                self.retire_workspace(&orphan_dir)?;
            }
        }
        Ok(())
    }

    pub fn unpack_if_present(&self, work_dir: &Path) -> Result<()> {
        self.recover_orphan()?;
        if self.target.try_exists()? {
            unpack_tdb_to_dir(&self.target, work_dir)?;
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

fn pack_locked(src_dir: &Path, bundle: &LockedBundle) -> Result<BundleStats> {
    let out_tdb = bundle.target();
    let mut rel_files: Vec<(String, PathBuf)> = Vec::new();
    collect_files_sorted(src_dir, src_dir, &mut rel_files)?;
    rel_files.sort_by(|a, b| a.0.cmp(&b.0));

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
            .checked_add(10 + rel.len() as u64)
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

    let seq = TDB_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut tmp_os = out_tdb.as_os_str().to_os_string();
    tmp_os.push(format!(".tmp.{}.{seq}", std::process::id()));
    let tmp_path = PathBuf::from(tmp_os);
    let write_res: Result<()> = (|| {
        {
            let mut f = File::create(&tmp_path)?;
            f.write_all(&header)?;
            f.write_all(&compressed)?;
            f.write_all(&digest)?;
            f.write_all(TDB1_MAGIC)?;
            f.sync_data()?;
        }
        fs::rename(&tmp_path, out_tdb)?;
        Ok(())
    })();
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
pub fn unpack_tdb_to_dir(tdb_path: impl AsRef<Path>, dst_dir: impl AsRef<Path>) -> Result<BundleStats> {
    unpack_into(tdb_path.as_ref(), dst_dir.as_ref(), false)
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
                    parts.push(os.to_string_lossy().into_owned());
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
        assert!(unpack_tdb_to_dir(&tdb, &dst).is_err());

        let _ = fs::remove_dir_all(&root);
    }

    /// TRA-76: runs the flock branch on Unix and the LockFileEx branch on Windows.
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
}
