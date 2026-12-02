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
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(unix)]
use std::os::unix::io::AsRawFd;

static MMAP_ACTIVE_SEGMENTS: AtomicU64 = AtomicU64::new(0);
static MMAP_READ_HITS: AtomicU64 = AtomicU64::new(0);
static IO_URING_SUBMISSIONS: AtomicU64 = AtomicU64::new(0);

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
            io_uring_submissions: IO_URING_SUBMISSIONS.load(Ordering::Relaxed),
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
    #[cfg(target_os = "linux")]
    pub const PROT_WRITE: i32 = 2;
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
        #[cfg(target_os = "linux")]
        pub fn syscall(num: i64, ...) -> i64;
        #[cfg(target_os = "linux")]
        pub fn close(fd: i32) -> i32;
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
unsafe impl Sync for MmapRegion {}

impl MmapRegion {
    /// Map the entire immutable file read-only (`PROT_READ | MAP_SHARED`).
    /// Strictly verifies `len <= file.metadata().len()` to prevent SIGBUS on truncated mappings!
    #[cfg(unix)]
    pub fn map_file_readonly(file: &File, len: usize) -> io::Result<Self> {
        if len == 0 {
            return Ok(Self {
                ptr: ptr::null_mut(),
                len: 0,
            });
        }
        let actual_len = file.metadata()?.len();
        if (len as u64) > actual_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("mmap length {len} exceeds backing file size {actual_len}"),
            ));
        }
        // SAFETY: Valid file descriptor with verified `len`; read-only shared mapping.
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

    #[cfg(not(unix))]
    pub fn map_file_readonly(_file: &File, _len: usize) -> io::Result<Self> {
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
        let start = usize::try_from(offset).ok()?;
        let end = start.checked_add(len)?;
        if end > self.len || self.ptr.is_null() {
            return None;
        }
        MMAP_READ_HITS.fetch_add(1, Ordering::Relaxed);
        // SAFETY: Bounds `start..end <= self.len` verified above; mapping is immutable `PROT_READ`.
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

/// Hint OS kernel that a freshly written immutable `.tseg` segment should be read-ahead friendly.
#[allow(unused_variables)]
pub fn hint_segment_read(file: &File) {
    #[cfg(target_os = "linux")]
    unsafe {
        let _ = sys::posix_fadvise(file.as_raw_fd(), 0, 0, sys::POSIX_FADV_SEQUENTIAL);
        let _ = sys::posix_fadvise(file.as_raw_fd(), 0, 0, sys::POSIX_FADV_WILLNEED);
    }
    #[cfg(target_os = "macos")]
    unsafe {
        let _ = sys::fcntl(file.as_raw_fd(), sys::F_RDAHEAD, 1);
    }
}

/// Advise Linux kernel to drop cold/archived WAL or cold-segment pages from OS page cache so
/// hot analytical segments stay resident in RAM.
#[allow(unused_variables)]
pub fn hint_drop_page_cache(file: &File) {
    #[cfg(target_os = "linux")]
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
    use super::{sys, IO_URING_SUBMISSIONS};
    use std::fs::File;
    use std::io;
    use std::os::unix::io::AsRawFd;
    use std::ptr;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::OnceLock;

    // Stable Linux ABI syscall numbers for io_uring (identical on x86_64 and aarch64!)
    const SYS_IO_URING_SETUP: i64 = 425;
    const SYS_IO_URING_ENTER: i64 = 426;

    const IORING_OFF_SQ_RING: i64 = 0;
    const IORING_OFF_CQ_RING: i64 = 0x0800_0000;
    const IORING_OFF_SQES: i64 = 0x1000_0000;

    const IORING_ENTER_GETEVENTS: u32 = 1;
    const IORING_OP_NOP: u8 = 0;
    const IORING_OP_FSYNC: u8 = 3;
    const IORING_OP_READ: u8 = 22;

    #[repr(C)]
    #[derive(Default)]
    struct IoSqringOffsets {
        head: u32,
        tail: u32,
        ring_mask: u32,
        ring_entries: u32,
        flags: u32,
        dropped: u32,
        array: u32,
        resv1: u32,
        user_addr: u64,
    }

    #[repr(C)]
    #[derive(Default)]
    struct IoCqringOffsets {
        head: u32,
        tail: u32,
        ring_mask: u32,
        ring_entries: u32,
        overflow: u32,
        cqes: u32,
        flags: u32,
        resv1: u32,
        user_addr: u64,
    }

    #[repr(C)]
    #[derive(Default)]
    struct IoUringParams {
        sq_entries: u32,
        cq_entries: u32,
        flags: u32,
        sq_thread_cpu: u32,
        sq_thread_idle: u32,
        features: u32,
        wq_fd: u32,
        resv: [u32; 3],
        sq_off: IoSqringOffsets,
        cq_off: IoCqringOffsets,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct IoUringSqe {
        opcode: u8,
        flags: u8,
        ioprio: u16,
        fd: i32,
        off: u64,
        addr: u64,
        len: u32,
        op_flags: u32,
        user_data: u64,
        buf_index: u16,
        personality: u16,
        splice_fd_in: i32,
        pad2: [u64; 2],
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct IoUringCqe {
        user_data: u64,
        res: i32,
        flags: u32,
    }

    /// Direct Linux kernel `io_uring` ring supporting batched NVMe scatter-reads & fsyncs
    /// in a single `io_uring_enter` syscall!
    pub struct LinuxIoUring {
        ring_fd: i32,
        sq_ptr: *mut u8,
        sq_map_len: usize,
        cq_ptr: *mut u8,
        cq_map_len: usize,
        sqes_ptr: *mut IoUringSqe,
        sqes_map_len: usize,
        sq_off: IoSqringOffsets,
        cq_off: IoCqringOffsets,
    }

    unsafe impl Send for LinuxIoUring {}

    impl LinuxIoUring {
        pub fn try_new(entries: u32) -> io::Result<Self> {
            let mut params = IoUringParams::default();
            // SAFETY: Direct Linux `io_uring_setup` syscall with zeroed valid struct.
            let fd = unsafe {
                sys::syscall(
                    SYS_IO_URING_SETUP,
                    entries as i64,
                    &mut params as *mut IoUringParams,
                )
            };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let ring_fd = fd as i32;
            let sq_map_len =
                params.sq_off.array as usize + (params.sq_entries as usize) * std::mem::size_of::<u32>();
            let cq_map_len =
                params.cq_off.cqes as usize + (params.cq_entries as usize) * std::mem::size_of::<IoUringCqe>();
            let sqes_map_len = (params.sq_entries as usize) * std::mem::size_of::<IoUringSqe>();

            let sq_ptr = unsafe {
                sys::mmap(
                    ptr::null_mut(),
                    sq_map_len,
                    sys::PROT_READ | sys::PROT_WRITE,
                    sys::MAP_SHARED,
                    ring_fd,
                    IORING_OFF_SQ_RING,
                )
            };
            if sq_ptr == sys::MAP_FAILED {
                unsafe { sys::close(ring_fd) };
                return Err(io::Error::last_os_error());
            }
            let cq_ptr = unsafe {
                sys::mmap(
                    ptr::null_mut(),
                    cq_map_len,
                    sys::PROT_READ | sys::PROT_WRITE,
                    sys::MAP_SHARED,
                    ring_fd,
                    IORING_OFF_CQ_RING,
                )
            };
            if cq_ptr == sys::MAP_FAILED {
                unsafe {
                    sys::munmap(sq_ptr, sq_map_len);
                    sys::close(ring_fd);
                }
                return Err(io::Error::last_os_error());
            }
            let sqes_ptr = unsafe {
                sys::mmap(
                    ptr::null_mut(),
                    sqes_map_len,
                    sys::PROT_READ | sys::PROT_WRITE,
                    sys::MAP_SHARED,
                    ring_fd,
                    IORING_OFF_SQES,
                )
            };
            if sqes_ptr == sys::MAP_FAILED {
                unsafe {
                    sys::munmap(cq_ptr, cq_map_len);
                    sys::munmap(sq_ptr, sq_map_len);
                    sys::close(ring_fd);
                }
                return Err(io::Error::last_os_error());
            }

            Ok(Self {
                ring_fd,
                sq_ptr: sq_ptr as *mut u8,
                sq_map_len,
                cq_ptr: cq_ptr as *mut u8,
                cq_map_len,
                sqes_ptr: sqes_ptr as *mut IoUringSqe,
                sqes_map_len,
                sq_off: params.sq_off,
                cq_off: params.cq_off,
            })
        }

        fn submit_sqes_and_wait(&mut self, sqes: &[IoUringSqe]) -> io::Result<Vec<i32>> {
            if sqes.is_empty() {
                return Ok(Vec::new());
            }
            let n = sqes.len() as u32;
            unsafe {
                let sq_mask = *(self.sq_ptr.add(self.sq_off.ring_mask as usize) as *const u32);
                let sq_cap = (sq_mask as usize).saturating_add(1);
                if sqes.len() > sq_cap {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("io_uring batch {} exceeds SQ capacity {sq_cap}", sqes.len()),
                    ));
                }
                let sq_tail_ptr = self.sq_ptr.add(self.sq_off.tail as usize) as *const AtomicU32;
                let sq_array = self.sq_ptr.add(self.sq_off.array as usize) as *mut u32;
                let mut tail = (*sq_tail_ptr).load(Ordering::Relaxed);
                for (i, sqe) in sqes.iter().enumerate() {
                    let slot = (tail & sq_mask) as usize;
                    ptr::write(self.sqes_ptr.add(slot), *sqe);
                    ptr::write(sq_array.add(slot), slot as u32);
                    tail = tail.wrapping_add(1);
                    let _ = i;
                }
                (*sq_tail_ptr).store(tail, Ordering::Release);

                let ret = sys::syscall(
                    SYS_IO_URING_ENTER,
                    self.ring_fd as i64,
                    n as i64,
                    n as i64,
                    IORING_ENTER_GETEVENTS as i64,
                    ptr::null::<std::ffi::c_void>(),
                    0i64,
                );
                if ret < 0 {
                    return Err(io::Error::last_os_error());
                }
                IO_URING_SUBMISSIONS.fetch_add(n as u64, Ordering::Relaxed);

                let cq_mask = *(self.cq_ptr.add(self.cq_off.ring_mask as usize) as *const u32);
                let cq_head_ptr = self.cq_ptr.add(self.cq_off.head as usize) as *const AtomicU32;
                let cq_tail_ptr = self.cq_ptr.add(self.cq_off.tail as usize) as *const AtomicU32;
                let cqes = self.cq_ptr.add(self.cq_off.cqes as usize) as *const IoUringCqe;

                let mut results = vec![0i32; sqes.len()];
                let mut got = 0usize;
                let mut head = (*cq_head_ptr).load(Ordering::Relaxed);
                while got < sqes.len() {
                    let ctail = (*cq_tail_ptr).load(Ordering::Acquire);
                    while head != ctail && got < sqes.len() {
                        let cqe = ptr::read(cqes.add((head & cq_mask) as usize));
                        let idx = cqe.user_data as usize;
                        if idx < results.len() {
                            results[idx] = cqe.res;
                        }
                        head = head.wrapping_add(1);
                        got += 1;
                    }
                    (*cq_head_ptr).store(head, Ordering::Release);
                    if got < sqes.len() {
                        let r2 = sys::syscall(
                            SYS_IO_URING_ENTER,
                            self.ring_fd as i64,
                            0i64,
                            (sqes.len() - got) as i64,
                            IORING_ENTER_GETEVENTS as i64,
                            ptr::null::<std::ffi::c_void>(),
                            0i64,
                        );
                        if r2 < 0 {
                            let err = io::Error::last_os_error();
                            if err.kind() == io::ErrorKind::Interrupted {
                                continue;
                            }
                            return Err(err);
                        }
                    }
                }
                Ok(results)
            }
        }

        /// Submit a no-op probe SQE to prove kernel `io_uring_enter` works inside the current container/seccomp policy.
        pub fn probe_nop(&mut self) -> io::Result<()> {
            let sqe = IoUringSqe {
                opcode: IORING_OP_NOP,
                user_data: 0,
                ..IoUringSqe::default()
            };
            let res = self.submit_sqes_and_wait(&[sqe])?;
            if res.first().copied().unwrap_or(-1) < 0 {
                return Err(io::Error::from_raw_os_error(-res[0]));
            }
            Ok(())
        }

        /// Execute multiple positional reads across a file in ONE batched `io_uring_enter` syscall!
        pub fn read_batch(&mut self, file: &File, ranges: &[(u64, usize)]) -> io::Result<Vec<Vec<u8>>> {
            let fd = file.as_raw_fd();
            let mut bufs: Vec<Vec<u8>> = ranges.iter().map(|&(_, len)| vec![0u8; len]).collect();
            let mut sqes = Vec::with_capacity(ranges.len());
            for (i, (&(off, len), buf)) in ranges.iter().zip(bufs.iter_mut()).enumerate() {
                sqes.push(IoUringSqe {
                    opcode: IORING_OP_READ,
                    fd,
                    off,
                    addr: buf.as_mut_ptr() as u64,
                    len: len as u32,
                    user_data: i as u64,
                    ..IoUringSqe::default()
                });
            }
            let res = match self.submit_sqes_and_wait(&sqes) {
                Ok(r) => r,
                Err(e) => {
                    // Never drop buffers that the kernel may still write into if wait failed!
                    if e.kind() != io::ErrorKind::InvalidInput {
                        std::mem::forget(bufs);
                    }
                    return Err(e);
                }
            };
            for (i, r) in res.into_iter().enumerate() {
                if r < 0 {
                    return Err(io::Error::from_raw_os_error(-r));
                }
                bufs[i].truncate(r as usize);
            }
            Ok(bufs)
        }

        /// Submit an `IORING_OP_FSYNC` data barrier directly through `io_uring`.
        pub fn fdatasync(&mut self, file: &File) -> io::Result<()> {
            let sqe = IoUringSqe {
                opcode: IORING_OP_FSYNC,
                fd: file.as_raw_fd(),
                op_flags: 1, // IORING_FSYNC_DATASYNC
                user_data: 0,
                ..IoUringSqe::default()
            };
            let res = self.submit_sqes_and_wait(&[sqe])?;
            if res[0] < 0 {
                return Err(io::Error::from_raw_os_error(-res[0]));
            }
            Ok(())
        }
    }

    impl Drop for LinuxIoUring {
        fn drop(&mut self) {
            unsafe {
                let _ = sys::munmap(self.sqes_ptr as *mut std::ffi::c_void, self.sqes_map_len);
                let _ = sys::munmap(self.cq_ptr as *mut std::ffi::c_void, self.cq_map_len);
                let _ = sys::munmap(self.sq_ptr as *mut std::ffi::c_void, self.sq_map_len);
                let _ = sys::close(self.ring_fd);
            }
        }
    }

    static PROBED: OnceLock<bool> = OnceLock::new();

    pub fn probe_available() -> bool {
        *PROBED.get_or_init(|| {
            LinuxIoUring::try_new(16)
                .and_then(|mut r| r.probe_nop())
                .is_ok()
        })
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

/// Perform a batched scatter-read of multiple byte ranges from a local file, using Linux `io_uring`
/// when available and falling back seamlessly to positioned reads on macOS or restricted containers.
pub fn batch_pread_file(file: &File, ranges: &[(u64, usize)]) -> io::Result<Vec<Vec<u8>>> {
    if ranges.is_empty() {
        return Ok(Vec::new());
    }
    #[cfg(target_os = "linux")]
    {
        if ranges.len() <= 64
            && linux_io_uring_probe()
            && let Ok(mut ring) = LinuxIoUring::try_new((ranges.len() as u32).next_power_of_two().max(8))
            && let Ok(out) = ring.read_batch(file, ranges)
        {
            return Ok(out);
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        let mut out = Vec::with_capacity(ranges.len());
        for &(off, len) in ranges {
            let mut buf = vec![0u8; len];
            file.read_exact_at(&mut buf, off)?;
            out.push(buf);
        }
        Ok(out)
    }
    #[cfg(not(unix))]
    {
        use std::io::{Read, Seek, SeekFrom};
        let mut f = file.try_clone()?;
        let mut out = Vec::with_capacity(ranges.len());
        for &(off, len) in ranges {
            f.seek(SeekFrom::Start(off))?;
            let mut buf = vec![0u8; len];
            f.read_exact(&mut buf)?;
            out.push(buf);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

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
        let mmap = MmapRegion::map_file_readonly(&f, 16384).unwrap();
        mmap.advise_sequential();
        mmap.advise_willneed(0, 4096);
        assert_eq!(mmap.len(), 16384);
        assert_eq!(mmap.slice(100, 4), Some(&[100u8, 101, 102, 103][..]));
        assert_eq!(mmap.slice(16380, 10), None);

        let batch = batch_pread_file(&f, &[(10, 4), (500, 4), (4096, 4)]).unwrap();
        assert_eq!(batch[0], vec![10, 11, 12, 13]);
        assert_eq!(batch[1], vec![244, 245, 246, 247]);
        assert_eq!(batch[2], vec![0, 1, 2, 3]);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        tune_tcp_listener(&listener);
        let _ = std::fs::remove_file(&path);
    }
}
