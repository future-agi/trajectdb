//! OS Kernel-Level Storage & Network Primitives (Zero External Crates).
//!
//! Directly leverages native Linux & Darwin kernel interfaces for petabyte-scale NVMe & network speed:
//! - **Zero-copy `mmap` (`MmapRegion`)** with `madvise(MADV_WILLNEED / MADV_SEQUENTIAL / MADV_RANDOM)`
//!   for immutable `.tseg` columnar segments (eliminates 4 syscalls + heap copies per block read!)
//! - **Linux `io_uring`** (`SYS_io_uring_setup` / `SYS_io_uring_enter`) for batched kernel-bypass
//!   NVMe scatter-gather reads & async fsync with automatic kernel detection and graceful fallback
//! - **Kernel WAL extent preallocation & cache bypass**: `fallocate(FALLOC_FL_KEEP_SIZE)` +
//!   `posix_fadvise` on Linux; `fcntl(F_NOCACHE)` / `F_RDAHEAD` / `F_PREALLOCATE` on macOS
//! - **Kernel Socket Tuning**: `SO_REUSEPORT` multi-queue steering + `TCP_QUICKACK` (Linux) + `TCP_NODELAY`

use std::fs::File;
use std::io;
use std::net::{TcpListener, TcpStream};
#[cfg(unix)]
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(unix)]
use std::os::unix::io::AsRawFd;

static MMAP_ACTIVE_SEGMENTS: AtomicU64 = AtomicU64::new(0);
static MMAP_READ_HITS: AtomicU64 = AtomicU64::new(0);

/// Live telemetry counters for kernel I/O acceleration (exported via `/api/v1/stats` and `/metrics`).
#[derive(Debug, Clone)]
pub struct KernelIoCapabilities {
    pub hw_crc32c: bool,
    pub simd_isa: &'static str,
    pub mmap_zero_copy: bool,
    pub mmap_active_segments: u64,
    pub mmap_read_hits: u64,
    pub io_uring_available: bool,
    pub io_uring_submissions: u64,
    pub direct_io_supported: bool,
    pub so_reuseport: bool,
    pub tcp_quickack: bool,
}

impl KernelIoCapabilities {
    pub fn detect() -> Self {
        let simd_isa = crate::query::simd::active_simd_isa();
        Self {
            hw_crc32c: crate::crypto::crc32c::is_hardware_accelerated(),
            simd_isa,
            mmap_zero_copy: cfg!(unix),
            mmap_active_segments: MMAP_ACTIVE_SEGMENTS.load(Ordering::Relaxed),
            mmap_read_hits: MMAP_READ_HITS.load(Ordering::Relaxed),
            io_uring_available: linux_io_uring_probe(),
            io_uring_submissions: crate::storage::io_uring_io::io_uring_sqes_submitted(),
            direct_io_supported: cfg!(any(target_os = "linux", target_os = "macos")),
            so_reuseport: cfg!(unix),
            tcp_quickack: cfg!(target_os = "linux"),
        }
    }
}

// ── Raw POSIX / Linux / Darwin FFI Declarations (standard C library, zero extra crates!) ─────────

#[cfg(unix)]
mod sys {
    use std::ffi::c_void;

    pub const PROT_READ: i32 = 1;
    pub const MAP_SHARED: i32 = 1;
    pub const MAP_FAILED: *mut c_void = !0usize as *mut c_void;

    pub const MADV_RANDOM: i32 = 1;
    pub const MADV_SEQUENTIAL: i32 = 2;
    pub const MADV_WILLNEED: i32 = 3;

    #[cfg(target_os = "linux")]
    pub const SOL_SOCKET: i32 = 1;
    #[cfg(target_os = "macos")]
    pub const SOL_SOCKET: i32 = 0xffff;

    #[cfg(target_os = "linux")]
    pub const SO_REUSEPORT: i32 = 15;
    #[cfg(target_os = "macos")]
    pub const SO_REUSEPORT: i32 = 0x0200;

    #[cfg(target_os = "linux")]
    pub const IPPROTO_TCP: i32 = 6;
    #[cfg(target_os = "linux")]
    pub const TCP_QUICKACK: i32 = 12;

    #[cfg(target_os = "linux")]
    pub const POSIX_FADV_SEQUENTIAL: i32 = 2;
    #[cfg(target_os = "linux")]
    pub const POSIX_FADV_WILLNEED: i32 = 3;
    #[cfg(target_os = "linux")]
    pub const POSIX_FADV_DONTNEED: i32 = 4;
    #[cfg(target_os = "linux")]
    pub const FALLOC_FL_KEEP_SIZE: i32 = 1;

    #[cfg(target_os = "macos")]
    pub const F_RDAHEAD: i32 = 45;
    #[cfg(target_os = "macos")]
    pub const F_NOCACHE: i32 = 48;

    unsafe extern "C" {
        pub fn mmap(
            addr: *mut c_void,
            len: usize,
            prot: i32,
            flags: i32,
            fd: i32,
            offset: i64,
        ) -> *mut c_void;
        pub fn munmap(addr: *mut c_void, len: usize) -> i32;
        pub fn madvise(addr: *mut c_void, len: usize, advice: i32) -> i32;
        pub fn setsockopt(
            socket: i32,
            level: i32,
            name: i32,
            value: *const c_void,
            option_len: u32,
        ) -> i32;

        #[cfg(target_os = "macos")]
        pub fn fcntl(fd: i32, cmd: i32, ...) -> i32;

        #[cfg(target_os = "linux")]
        pub fn posix_fadvise(fd: i32, offset: i64, len: i64, advice: i32) -> i32;
        #[cfg(target_os = "linux")]
        pub fn fallocate(fd: i32, mode: i32, offset: i64, len: i64) -> i32;
    }
}

// ── Zero-Copy Memory-Mapped Immutable Segment Region (`MmapRegion`) ──────────────────────────────

/// Safe RAII read-only memory mapping over an immutable `.tseg` segment file.
///
/// Gives zero-syscall, zero-copy access directly into kernel page tables for columnar scans.
/// Backed by `ColumnarSegment`'s `DeferredUnlinkGuard` so the underlying inode remains valid
/// even if background compaction unlinks the filename while concurrent queries are running.
pub struct MmapRegion {
    ptr: *mut std::ffi::c_void,
    len: usize,
}

// SAFETY: `MmapRegion` is an immutable `PROT_READ` mapping whose backing inode is held open or
// guarded for the full lifetime of `MmapRegion`; concurrent read-only slices across threads are safe.
unsafe impl Send for MmapRegion {}
// SAFETY: `MmapRegion` exposes only immutable read-only slices over a `PROT_READ` mapping with no
// interior mutability.
unsafe impl Sync for MmapRegion {}

impl MmapRegion {
    /// Map the entire immutable file read-only (`PROT_READ | MAP_SHARED`).
    /// Strictly verifies `len <= file.metadata().len()` and `len <= isize::MAX` to prevent
    /// invalid slice lengths and immediate out-of-bounds SIGBUS on truncated mappings.
    ///
    /// # Safety
    ///
    /// The caller MUST guarantee that the backing file inode remains immutable and is NEVER
    /// modified or truncated by this process or any external process for the entire lifetime of
    /// the returned `MmapRegion` (and any slices borrowed from it). Concurrent modification or
    /// truncation of a `MAP_SHARED` backing file causes Undefined Behavior or `SIGBUS`.
    #[cfg(unix)]
    pub unsafe fn map_file_readonly(file: &File, len: usize) -> io::Result<Self> {
        if len == 0 {
            return Ok(Self {
                ptr: ptr::null_mut(),
                len: 0,
            });
        }
        if len > isize::MAX as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("mmap length {len} exceeds isize::MAX"),
            ));
        }
        let actual_len = file.metadata()?.len();
        if (len as u64) > actual_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("mmap length {len} exceeds backing file size {actual_len}"),
            ));
        }
        // SAFETY: Valid file descriptor with verified `len <= actual_len` and `len <= isize::MAX`;
        // caller upholds backing-inode immutability for the lifetime of `MmapRegion`.
        let p = unsafe {
            sys::mmap(
                ptr::null_mut(),
                len,
                sys::PROT_READ,
                sys::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if p == sys::MAP_FAILED || p.is_null() {
            return Err(io::Error::last_os_error());
        }
        MMAP_ACTIVE_SEGMENTS.fetch_add(1, Ordering::Relaxed);
        Ok(Self { ptr: p, len })
    }

    /// Map the entire immutable file read-only (`PROT_READ | MAP_SHARED`).
    ///
    /// # Safety
    ///
    /// Same safety invariants as the Unix implementation: the backing file inode must remain
    /// immutable and untruncated for the lifetime of the returned `MmapRegion`.
    #[cfg(not(unix))]
    pub unsafe fn map_file_readonly(_file: &File, _len: usize) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "mmap unsupported on this platform",
        ))
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Borrow a bounds-checked slice directly out of the kernel page mapping (zero syscalls!).
    #[inline]
    pub fn slice(&self, offset: u64, len: usize) -> Option<&[u8]> {
        if len == 0 {
            return Some(&[]);
        }
        if len > isize::MAX as usize {
            return None;
        }
        let start = usize::try_from(offset).ok()?;
        let end = start.checked_add(len)?;
        if end > self.len || self.ptr.is_null() {
            return None;
        }
        MMAP_READ_HITS.fetch_add(1, Ordering::Relaxed);
        // SAFETY: Bounds `start..end <= self.len` and `len <= isize::MAX` verified above;
        // mapping is immutable `PROT_READ` under `map_file_readonly`'s safety contract.
        unsafe { Some(std::slice::from_raw_parts((self.ptr as *const u8).add(start), len)) }
    }

    /// Hint kernel page fault prefetcher for sequential columnar scanning.
    #[cfg(unix)]
    pub fn advise_sequential(&self) {
        if !self.ptr.is_null() && self.len > 0 {
            // SAFETY: Valid mmap range.
            unsafe {
                let _ = sys::madvise(self.ptr, self.len, sys::MADV_SEQUENTIAL);
            }
        }
    }

    /// Hint kernel page table for point-lookup / random row-group access.
    #[cfg(unix)]
    pub fn advise_random(&self) {
        if !self.ptr.is_null() && self.len > 0 {
            // SAFETY: Valid mmap range.
            unsafe {
                let _ = sys::madvise(self.ptr, self.len, sys::MADV_RANDOM);
            }
        }
    }

    /// Trigger asynchronous kernel page-in (`MADV_WILLNEED`) for a specific section byte range.
    #[cfg(unix)]
    pub fn advise_willneed(&self, offset: u64, len: usize) {
        if self.ptr.is_null() || len == 0 {
            return;
        }
        let Ok(start) = usize::try_from(offset) else {
            return;
        };
        if start.saturating_add(len) <= self.len {
            // SAFETY: Range stays strictly inside `[self.ptr, self.ptr + self.len)`.
            unsafe {
                let _ = sys::madvise(
                    (self.ptr as *mut u8).add(start) as *mut std::ffi::c_void,
                    len,
                    sys::MADV_WILLNEED,
                );
            }
        }
    }

    #[cfg(not(unix))]
    pub fn advise_sequential(&self) {}
    #[cfg(not(unix))]
    pub fn advise_random(&self) {}
    #[cfg(not(unix))]
    pub fn advise_willneed(&self, _offset: u64, _len: usize) {}
}

impl Drop for MmapRegion {
    fn drop(&mut self) {
        #[cfg(unix)]
        if !self.ptr.is_null() && self.len > 0 {
            // SAFETY: `self.ptr` and `self.len` came directly from `sys::mmap`.
            unsafe {
                let _ = sys::munmap(self.ptr, self.len);
            }
            MMAP_ACTIVE_SEGMENTS.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

// ── WAL & Columnar Segment Kernel File Hints ─────────────────────────────────────────────────────

/// Apply OS kernel optimizations to an open WAL segment:
/// - **Linux:** `fallocate(FALLOC_FL_KEEP_SIZE)` pre-allocates contiguous NVMe extents without
///   mutating logical file size (avoids ext4/XFS extent-tree journaling locks on every append!).
/// - **macOS:** optional `F_NOCACHE` bypasses the Unified Buffer Cache when `direct_io` is enabled.
#[allow(unused_variables)]
pub fn hint_wal_file(file: &File, prealloc_bytes: u64, direct_io: bool) {
    #[cfg(target_os = "linux")]
    {
        if prealloc_bytes > 0 {
            let cap = prealloc_bytes.min(64 * 1024 * 1024) as i64;
            // SAFETY: Valid file descriptor; best-effort advisory extent preallocation.
            unsafe {
                let _ = sys::fallocate(file.as_raw_fd(), sys::FALLOC_FL_KEEP_SIZE, 0, cap);
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        if direct_io {
            // SAFETY: Valid fd; Darwin `F_NOCACHE` requests direct-NVMe uncached streaming.
            unsafe {
                let _ = sys::fcntl(file.as_raw_fd(), sys::F_NOCACHE, 1);
            }
        }
    }
}

/// True on targets where [`hint_column_range_willneed`] issues a real read-ahead hint
/// (`posix_fadvise` on Linux, `F_RDADVISE` on macOS). Elsewhere, Windows included, it does nothing,
/// so callers can skip the work of planning hints and opening files for them.
#[inline]
pub const fn willneed_supported() -> bool {
    cfg!(any(target_os = "linux", target_os = "macos"))
}

/// Advise the OS kernel to asynchronously prefetch a specific column byte range `[offset, offset+len)`
/// into page cache (pipelining multi-segment cold NVMe/Hyperdisk I/O without loading unprojected columns!).
#[allow(unused_variables)]
pub fn hint_column_range_willneed(file: &File, offset: u64, len: u64) {
    // Other targets have no range read-ahead hint, so there is nothing to do there.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if len == 0 {
        return;
    }
    #[cfg(target_os = "linux")]
    // SAFETY: `file` holds a live open fd and `offset`/`len` are clamped to `0..=i64::MAX`;
    // `posix_fadvise` is a non-mutating kernel read-ahead advisory hint.
    unsafe {
        let _ = sys::posix_fadvise(
            file.as_raw_fd(),
            offset.min(i64::MAX as u64) as i64,
            len.min(i64::MAX as u64) as i64,
            sys::POSIX_FADV_WILLNEED,
        );
    }
    #[cfg(target_os = "macos")]
    {
        #[repr(C)]
        struct Radvisory {
            ra_offset: i64,
            ra_count: i32,
        }
        const F_RDADVISE: i32 = 44;
        let adv = Radvisory {
            ra_offset: offset.min(i64::MAX as u64) as i64,
            ra_count: len.min(i32::MAX as u64) as i32,
        };
        // SAFETY: `file` holds a live open fd and `&adv` points to an initialized `Radvisory`
        // matching Darwin's `struct radvisory` ABI for `F_RDADVISE`.
        unsafe {
            let _ = sys::fcntl(file.as_raw_fd(), F_RDADVISE, &adv as *const Radvisory);
        }
    }
}

/// Hint OS kernel that a freshly written immutable `.tseg` segment should be read-ahead friendly.
#[allow(unused_variables)]
pub fn hint_segment_read(file: &File) {
    #[cfg(target_os = "linux")]
    // SAFETY: `file` holds a live open fd; `posix_fadvise` over `[0, EOF)` is an advisory hint.
    unsafe {
        let _ = sys::posix_fadvise(file.as_raw_fd(), 0, 0, sys::POSIX_FADV_SEQUENTIAL);
        let _ = sys::posix_fadvise(file.as_raw_fd(), 0, 0, sys::POSIX_FADV_WILLNEED);
    }
    #[cfg(target_os = "macos")]
    // SAFETY: `file` holds a live open fd; `F_RDAHEAD` takes an `int` flag (`1`) on Darwin.
    unsafe {
        let _ = sys::fcntl(file.as_raw_fd(), sys::F_RDAHEAD, 1);
    }
}

/// Advise Linux kernel to drop cold/archived WAL or cold-segment pages from OS page cache so
/// hot analytical segments stay resident in RAM.
#[allow(unused_variables)]
pub fn hint_drop_page_cache(file: &File) {
    #[cfg(target_os = "linux")]
    // SAFETY: `file` holds a live open fd; `POSIX_FADV_DONTNEED` is a safe page-cache eviction hint.
    unsafe {
        let _ = sys::posix_fadvise(file.as_raw_fd(), 0, 0, sys::POSIX_FADV_DONTNEED);
    }
}

// ── Kernel Socket Tuning (`SO_REUSEPORT`, `TCP_QUICKACK`, `TCP_NODELAY`) ─────────────────────────

/// Apply kernel socket options to a listening TCP socket (`SO_REUSEPORT` for multi-queue steering).
pub fn tune_tcp_listener(listener: &TcpListener) {
    #[cfg(unix)]
    {
        let on: i32 = 1;
        // SAFETY: Valid socket fd and integer pointer.
        unsafe {
            let _ = sys::setsockopt(
                listener.as_raw_fd(),
                sys::SOL_SOCKET,
                sys::SO_REUSEPORT,
                &on as *const i32 as *const std::ffi::c_void,
                std::mem::size_of::<i32>() as u32,
            );
        }
    }
    let _ = listener;
}

/// Apply low-latency kernel TCP socket options (`TCP_NODELAY` + Linux `TCP_QUICKACK`).
pub fn tune_tcp_stream(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    #[cfg(target_os = "linux")]
    {
        let on: i32 = 1;
        // SAFETY: Valid TCP socket fd; `TCP_QUICKACK` disables 40ms delayed-ACK stalls on RPC frames.
        unsafe {
            let _ = sys::setsockopt(
                stream.as_raw_fd(),
                sys::IPPROTO_TCP,
                sys::TCP_QUICKACK,
                &on as *const i32 as *const std::ffi::c_void,
                std::mem::size_of::<i32>() as u32,
            );
        }
    }
}

// ── Native Linux Kernel `io_uring` Engine (Direct Syscalls — Zero External Crates!) ──────────────

#[cfg(target_os = "linux")]
mod uring_linux {
    use crate::storage::io_uring_io::IoUringRing;
    use std::fs::File;
    use std::io;
    use std::os::unix::io::AsRawFd;

    /// Direct Linux kernel `io_uring` ring supporting batched NVMe scatter-reads & fsyncs
    /// in a single `io_uring_enter` syscall, backed by `crate::storage::io_uring_io::IoUringRing`
    /// (with ring poisoning, generation-tagged `user_data`, range validation, partial-submit /
    /// `EINTR` retry, short-read `pread` completion, and `close`-before-`munmap`).
    pub struct LinuxIoUring {
        inner: IoUringRing,
    }

    impl LinuxIoUring {
        pub fn try_new(entries: u32) -> io::Result<Self> {
            Ok(Self {
                inner: IoUringRing::try_new(entries)?,
            })
        }

        /// Returns `true` if a prior submission failed mid-flight and this ring MUST be discarded.
        #[inline]
        pub fn is_poisoned(&self) -> bool {
            self.inner.is_poisoned()
        }

        /// Submit a no-op probe SQE to prove kernel `io_uring_enter` works inside the current container/seccomp policy.
        pub fn probe_nop(&mut self) -> io::Result<()> {
            self.inner.probe_nop()
        }

        /// Raw ring operation. Returns submission and completion errors directly.
        /// Use [`crate::storage::io_uring_io::read_ranges_batched`] for automatic
        /// `pread` retry and retirement of rings with unsupported read operations.
        pub fn read_batch(&mut self, file: &File, ranges: &[(u64, usize)]) -> io::Result<Vec<Vec<u8>>> {
            self.inner.read_batch(file.as_raw_fd(), ranges)
        }

        /// Submit an `IORING_OP_FSYNC` data barrier directly through `io_uring`.
        pub fn fdatasync(&mut self, file: &File) -> io::Result<()> {
            self.inner.fdatasync(file.as_raw_fd())
        }
    }

    pub fn probe_available() -> bool {
        crate::storage::io_uring_io::io_uring_available()
    }
}

#[cfg(target_os = "linux")]
pub use uring_linux::LinuxIoUring;

pub fn linux_io_uring_probe() -> bool {
    #[cfg(target_os = "linux")]
    {
        uring_linux::probe_available()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Perform a batched scatter-read of multiple byte ranges from a local file, delegating directly
/// to `crate::storage::io_uring_io::read_ranges_batched` (thread-local Linux `io_uring` ring with
/// range validation, ring poisoning, short-read completion, and portable `pread` fallback).
pub fn batch_pread_file(file: &File, ranges: &[(u64, usize)]) -> io::Result<Vec<Vec<u8>>> {
    crate::storage::io_uring_io::read_ranges_batched(file, ranges)
}

// ── Directory and file flushes ───────────────────────────────────────────────────────────────────

/// Flush directory `dir` so that a rename, create or remove of one of its entries is durable.
///
/// Every directory flush in the crate goes through this function or [`DirSync`], except
/// `sync_snapshot_parent` in `edge.rs` (the edge build does not compile `storage`; that function
/// is compiled only on Unix). Each caller keeps its own error handling: callers that propagate
/// the error use `?`, best-effort callers ignore it.
///
/// On every target except Windows this is exactly `File::open(dir)?.sync_all()`.
///
/// On Windows it does nothing and returns `Ok(())` without opening the directory. Windows has no
/// directory fsync, and `std::fs::File::open` does not pass `FILE_FLAG_BACKUP_SEMANTICS`, so it
/// cannot open a directory there. NTFS records creates, renames and removes in its metadata
/// journal, so the established practice is to flush the file's own data and rely on the journal
/// for the entry. PostgreSQL does the same (`fsync_fname` returns success when a
/// directory cannot be opened on Windows), and so does RocksDB (`WinDirectory::Fsync` returns
/// success without flushing anything). See `docs/operations/windows.md`.
pub fn sync_dir(dir: impl AsRef<std::path::Path>) -> io::Result<()> {
    DirSync::open(dir)?.sync_all()
}

/// A directory flush that is opened before a rename and performed after it, so that a failure to
/// open the directory is reported before the rename happens.
///
/// On every target except Windows, [`DirSync::open`] is `File::open(dir)` and
/// [`DirSync::sync_all`] is `File::sync_all`. On Windows both do nothing, for the reasons given
/// on [`sync_dir`].
pub struct DirSync {
    #[cfg(not(windows))]
    dir: File,
}

impl DirSync {
    pub fn open(dir: impl AsRef<std::path::Path>) -> io::Result<Self> {
        #[cfg(not(windows))]
        {
            Ok(Self {
                dir: File::open(dir)?,
            })
        }
        #[cfg(windows)]
        {
            let _ = dir;
            Ok(Self {})
        }
    }

    pub fn sync_all(&self) -> io::Result<()> {
        #[cfg(not(windows))]
        {
            self.dir.sync_all()
        }
        #[cfg(windows)]
        {
            Ok(())
        }
    }
}

/// Open the existing regular file `path` so that `sync_all` or `sync_data` can be called on it.
///
/// On every target except Windows this is exactly `File::open(path)` (read-only). On Windows the
/// file is opened with write access instead, because `FlushFileBuffers` fails with
/// `ERROR_ACCESS_DENIED` on a read-only handle. Nothing is written through the handle.
pub fn open_file_for_sync(path: impl AsRef<std::path::Path>) -> io::Result<File> {
    #[cfg(not(windows))]
    {
        File::open(path)
    }
    #[cfg(windows)]
    {
        std::fs::OpenOptions::new().write(true).open(path)
    }
}

/// Shorten the existing file `path` to `len` bytes and sync it. Used to take back a failed append.
///
/// This opens the file again with write access, because Windows cannot shorten a file through a
/// handle that may only append.
pub fn truncate_and_sync(path: impl AsRef<std::path::Path>, len: u64) -> io::Result<()> {
    let file = std::fs::OpenOptions::new().write(true).open(path)?;
    file.set_len(len)?;
    file.sync_data()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn truncate_and_sync_takes_back_an_append_while_the_append_handle_is_open() {
        let path = std::env::temp_dir().join(format!(
            "trajectdb_truncate_and_sync_{}.bin",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let missing = truncate_and_sync(&path, 0).unwrap_err();
        assert_eq!(missing.kind(), io::ErrorKind::NotFound);
        assert!(!path.exists(), "a missing file is not created");

        std::fs::write(&path, b"kept").unwrap();
        let mut appender = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
        appender.write_all(b"torn").unwrap();
        truncate_and_sync(&path, 4).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"kept");

        appender.write_all(b"next").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"keptnext");
        drop(appender);
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn test_mmap_region_and_batch_pread_and_kernel_hints() {
        let path = std::env::temp_dir().join(format!(
            "trajectdb_kernel_io_{}.bin",
            std::process::id()
        ));
        {
            let mut f = File::create(&path).unwrap();
            hint_wal_file(&f, 65536, false);
            let data: Vec<u8> = (0..16384u32).map(|i| (i & 0xFF) as u8).collect();
            f.write_all(&data).unwrap();
            f.sync_data().unwrap();
        }
        let f = File::open(&path).unwrap();
        hint_segment_read(&f);
        // SAFETY: Temp file was flushed/synced and is read-only for the test duration.
        let mapped = unsafe { MmapRegion::map_file_readonly(&f, 16384) };
        #[cfg(unix)]
        {
            let mmap = mapped.unwrap();
            mmap.advise_sequential();
            mmap.advise_willneed(0, 4096);
            assert_eq!(mmap.len(), 16384);
            assert_eq!(mmap.slice(100, 4), Some(&[100u8, 101, 102, 103][..]));
            assert_eq!(mmap.slice(16380, 10), None);
        }
        // Other targets have no mapping: every caller falls back to `pread` when
        // `map_file_readonly` fails, and the batched read below is that fallback.
        #[cfg(not(unix))]
        {
            let Err(err) = mapped else {
                panic!("mmap must report Unsupported off Unix");
            };
            assert_eq!(err.kind(), io::ErrorKind::Unsupported);
            assert!(!KernelIoCapabilities::detect().mmap_zero_copy);
        }

        let batch = batch_pread_file(&f, &[(10, 4), (500, 4), (4096, 4)]).unwrap();
        assert_eq!(batch[0], vec![10, 11, 12, 13]);
        assert_eq!(batch[1], vec![244, 245, 246, 247]);
        assert_eq!(batch[2], vec![0, 1, 2, 3]);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        tune_tcp_listener(&listener);
        let _ = std::fs::remove_file(&path);
    }

    /// The flush helpers must succeed on a writable directory and file on every target, including
    /// Windows, where a plain `File::open` of a directory fails.
    #[test]
    fn test_sync_dir_and_open_file_for_sync() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_kernel_io_sync_{}_{}",
            std::process::id(),
            crate::model::ids::SpanId::new_random().to_hex()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("data.bin");
        {
            let mut f = File::create(&file).unwrap();
            f.write_all(b"flush").unwrap();
        }
        sync_dir(&dir).unwrap();
        let held = DirSync::open(&dir).unwrap();
        std::fs::rename(&file, dir.join("renamed.bin")).unwrap();
        held.sync_all().unwrap();
        let f = open_file_for_sync(dir.join("renamed.bin")).unwrap();
        f.sync_data().unwrap();
        f.sync_all().unwrap();
        drop(f);
        assert_eq!(std::fs::read(dir.join("renamed.bin")).unwrap(), b"flush");
        // Other targets open the directory, so a missing one is an error; the Windows no-op does
        // not open it, so it succeeds.
        if cfg!(not(windows)) {
            assert!(sync_dir(dir.join("missing")).is_err());
            assert!(DirSync::open(dir.join("missing")).is_err());
        } else {
            assert!(sync_dir(dir.join("missing")).is_ok());
            assert!(DirSync::open(dir.join("missing")).is_ok());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
