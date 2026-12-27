//! Zero-Crate Linux `io_uring` Async NVMe Batched I/O Engine with Cross-Platform `pread` Fallback.
//!
//! Directly targets the Linux kernel `io_uring` ABI (`SYS_io_uring_setup = 425`,
//! `SYS_io_uring_enter = 426`, `SYS_io_uring_register = 427` on both `x86_64` and `aarch64`)
//! without any external crate dependencies:
//! - Exact `#[repr(C)]` kernel UAPI definitions verified at compile time (`IoUringSqe == 64B`,
//!   `IoUringCqe == 16B`, `IoUringParams == 120B`).
//! - Reusable thread-local / mutex-guarded `IoUringRing` submitting up to ring-depth
//!   `IORING_OP_READ` SQEs in a SINGLE `io_uring_enter` syscall (`IORING_ENTER_GETEVENTS`),
//!   preserving request order via `user_data` and completing short reads safely.
//! - The high-level readers use positioned `pread` on other OSes, when disabled by
//!   `TRAJECTDB_DISABLE_IO_URING=1`, or if a real one-byte read probe fails.
//! - A failed read completion retries the entire batch through `pread`, preserving
//!   filesystem errors. Unsupported operations retire the ring. An interrupted
//!   submission with outstanding completions still discards the poisoned ring.

use std::fs::File;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};

/// Maximum single byte-range read permitted per request (256 MiB, fits safely in `IoUringSqe::len: u32`).
pub const MAX_SINGLE_READ_BYTES: usize = 256 * 1024 * 1024;
/// Default `io_uring` SQ ring depth (power of two; covers all 22 core `.tseg` columns in 1 batch).
pub const DEFAULT_RING_DEPTH: u32 = 64;

/// Environment variable that forces the `pread` fallback even on Linux kernels with `io_uring`.
pub const DISABLE_IO_URING_ENV: &str = "TRAJECTDB_DISABLE_IO_URING";

static IO_URING_BATCHES_SUBMITTED: AtomicU64 = AtomicU64::new(0);
static IO_URING_SQES_SUBMITTED: AtomicU64 = AtomicU64::new(0);

/// Number of batched `io_uring` read submissions executed by this process.
#[inline]
pub fn io_uring_batches_submitted() -> u64 {
    IO_URING_BATCHES_SUBMITTED.load(Ordering::Relaxed)
}

/// Total number of `io_uring` SQEs submitted by this engine.
#[inline]
pub fn io_uring_sqes_submitted() -> u64 {
    IO_URING_SQES_SUBMITTED.load(Ordering::Relaxed)
}

// ── Linux Kernel `io_uring` UAPI Structs (Verified Against `include/uapi/linux/io_uring.h`) ──────

/// Linux `struct io_sqring_offsets` (40 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IoSqringOffsets {
    pub head: u32,
    pub tail: u32,
    pub ring_mask: u32,
    pub ring_entries: u32,
    pub flags: u32,
    pub dropped: u32,
    pub array: u32,
    pub resv1: u32,
    pub user_addr: u64,
}

/// Linux `struct io_cqring_offsets` (40 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IoCqringOffsets {
    pub head: u32,
    pub tail: u32,
    pub ring_mask: u32,
    pub ring_entries: u32,
    pub overflow: u32,
    pub cqes: u32,
    pub flags: u32,
    pub resv1: u32,
    pub user_addr: u64,
}

/// Linux `struct io_uring_params` (120 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IoUringParams {
    pub sq_entries: u32,
    pub cq_entries: u32,
    pub flags: u32,
    pub sq_thread_cpu: u32,
    pub sq_thread_idle: u32,
    pub features: u32,
    pub wq_fd: u32,
    pub resv: [u32; 3],
    pub sq_off: IoSqringOffsets,
    pub cq_off: IoCqringOffsets,
}

/// Linux `struct io_uring_sqe` (64 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IoUringSqe {
    pub opcode: u8,
    pub flags: u8,
    pub ioprio: u16,
    pub fd: i32,
    pub off: u64,
    pub addr: u64,
    pub len: u32,
    pub op_flags: u32,
    pub user_data: u64,
    pub buf_index: u16,
    pub personality: u16,
    pub splice_fd_in: i32,
    pub addr3: u64,
    pub resv: u64,
}

/// Linux `struct io_uring_cqe` (16 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IoUringCqe {
    pub user_data: u64,
    pub res: i32,
    pub flags: u32,
}

// Compile-time Linux kernel ABI layout verification (runs on EVERY target!).
const _: () = {
    assert!(std::mem::size_of::<IoSqringOffsets>() == 40);
    assert!(std::mem::size_of::<IoCqringOffsets>() == 40);
    assert!(std::mem::size_of::<IoUringParams>() == 120);
    assert!(std::mem::size_of::<IoUringSqe>() == 64);
    assert!(std::mem::size_of::<IoUringCqe>() == 16);
};

// ── Shared Range Validation & `pread` Fallback ───────────────────────────────────────────────────

/// Validate every `(offset, len)` request for `u64` end-offset overflow and maximum read cap.
#[inline]
pub fn validate_ranges(ranges: &[(u64, usize)]) -> io::Result<()> {
    for &(offset, len) in ranges {
        if len > MAX_SINGLE_READ_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "batched read length {len} exceeds maximum {MAX_SINGLE_READ_BYTES} bytes"
                ),
            ));
        }
        let len_u64 = u64::try_from(len).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "batched read length overflow")
        })?;
        if offset.checked_add(len_u64).is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("batched read offset {offset} + length {len} overflows u64"),
            ));
        }
    }
    Ok(())
}

#[inline]
fn is_io_uring_disabled_by_env() -> bool {
    // Only the injected reader thread uses an inert ring regardless of host settings.
    #[cfg(all(test, unix))]
    if linux_impl::READ_ERRNO.get().is_some() {
        return false;
    }
    matches!(
        std::env::var(DISABLE_IO_URING_ENV).as_deref(),
        Ok("1") | Ok("true") | Ok("TRUE") | Ok("yes") | Ok("YES")
    )
}

/// Portable positioned read fallback (`FileExt::read_exact_at` on Unix, `seek` + `read_exact`
/// elsewhere). Preserves exact error semantics (`InvalidInput`, `UnexpectedEof`).
pub fn read_ranges_pread(file: &File, ranges: &[(u64, usize)]) -> io::Result<Vec<Vec<u8>>> {
    validate_ranges(ranges)?;
    if ranges.is_empty() {
        return Ok(Vec::new());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        let mut out = Vec::with_capacity(ranges.len());
        for &(offset, len) in ranges {
            if len == 0 {
                out.push(Vec::new());
                continue;
            }
            let mut buf = vec![0u8; len];
            file.read_exact_at(&mut buf, offset)?;
            out.push(buf);
        }
        Ok(out)
    }
    #[cfg(not(unix))]
    {
        use std::io::{Read, Seek, SeekFrom};
        let mut cloned = file.try_clone()?;
        let mut out = Vec::with_capacity(ranges.len());
        for &(offset, len) in ranges {
            if len == 0 {
                out.push(Vec::new());
                continue;
            }
            cloned.seek(SeekFrom::Start(offset))?;
            let mut buf = vec![0u8; len];
            cloned.read_exact(&mut buf)?;
            out.push(buf);
        }
        Ok(out)
    }
}

// ── Native Linux `io_uring` Ring Implementation (Direct Kernel Syscalls) ─────────────────────────

#[cfg(any(target_os = "linux", all(test, unix)))]
mod linux_impl {
    use super::{
        IO_URING_BATCHES_SUBMITTED, IO_URING_SQES_SUBMITTED, IoCqringOffsets, IoSqringOffsets,
        IoUringCqe, IoUringParams, IoUringSqe, validate_ranges,
    };
    use std::ffi::c_void;
    use std::io;
    use std::os::unix::io::RawFd;
    use std::ptr;
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicU32, Ordering};

    // A fresh test thread can exercise the real SQE construction, CQE handling
    // and reader state machines without requiring kernel support or privileges.
    #[cfg(test)]
    std::thread_local! {
        pub(super) static READ_ERRNO: std::cell::Cell<Option<i32>> = const { std::cell::Cell::new(None) };
        pub(super) static TEST_SQES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    // Linux kernel `io_uring` syscall numbers (unified ABI across Linux architectures).
    pub const SYS_IO_URING_SETUP: i64 = 425;
    pub const SYS_IO_URING_ENTER: i64 = 426;
    pub const SYS_IO_URING_REGISTER: i64 = 427;

    const PROT_READ: i32 = 1;
    const PROT_WRITE: i32 = 2;
    const MAP_SHARED: i32 = 0x0001;
    const MAP_POPULATE: i32 = 0x8000;
    const MAP_FAILED: *mut c_void = !0usize as *mut c_void;

    const IORING_OFF_SQ_RING: i64 = 0;
    const IORING_OFF_CQ_RING: i64 = 0x0800_0000;
    const IORING_OFF_SQES: i64 = 0x1000_0000;

    const IORING_FEAT_SINGLE_MMAP: u32 = 1 << 0;
    const IORING_ENTER_GETEVENTS: u32 = 1 << 0;

    const IORING_OP_NOP: u8 = 0;
    const IORING_OP_FSYNC: u8 = 3;
    const IORING_OP_READ: u8 = 22;
    const IORING_FSYNC_DATASYNC: u32 = 1;

    const EPERM: i32 = 1;
    const EINTR: i32 = 4;
    const ENOMEM: i32 = 12;
    const EACCES: i32 = 13;
    const ENOSYS: i32 = 38;
    const EINVAL: i32 = 22;
    const EOPNOTSUPP: i32 = 95;

    unsafe extern "C" {
        fn syscall(num: i64, ...) -> i64;
        fn mmap(
            addr: *mut c_void,
            len: usize,
            prot: i32,
            flags: i32,
            fd: i32,
            offset: i64,
        ) -> *mut c_void;
        fn munmap(addr: *mut c_void, len: usize) -> i32;
        fn close(fd: i32) -> i32;
        fn pread(fd: i32, buf: *mut c_void, count: usize, offset: i64) -> isize;
    }

    #[inline]
    pub fn is_ring_unavailable_error(err: &io::Error) -> bool {
        matches!(
            err.raw_os_error(),
            Some(ENOSYS | EPERM | EACCES | ENOMEM | EINVAL | EOPNOTSUPP)
        )
    }

    /// Finish a short read via positioned `pread`, retrying on `EINTR` and reporting `UnexpectedEof`
    /// if the file ends before `buf.len()` bytes are read.
    fn pread_exact_fd(fd: RawFd, mut buf: &mut [u8], mut offset: u64) -> io::Result<()> {
        while !buf.is_empty() {
            let off_i64 = i64::try_from(offset).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "pread offset exceeds i64::MAX")
            })?;
            // SAFETY: `buf` is valid writable memory of `buf.len()` bytes.
            let n = unsafe { pread(fd, buf.as_mut_ptr() as *mut c_void, buf.len(), off_i64) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(EINTR) {
                    continue;
                }
                return Err(err);
            }
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF during io_uring short-read completion",
                ));
            }
            let got = n as usize;
            buf = &mut buf[got..];
            offset = offset
                .checked_add(got as u64)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "pread offset overflow"))?;
        }
        Ok(())
    }

    /// Safe RAII handle around a Linux kernel `io_uring` instance (`ring_fd` + SQ/CQ/SQE mmaps).
    pub struct IoUringRing {
        ring_fd: RawFd,
        sq_ptr: *mut u8,
        sq_map_len: usize,
        cq_ptr: *mut u8,
        cq_map_len: usize, // 0 when `IORING_FEAT_SINGLE_MMAP` shares `sq_ptr`
        sqes_ptr: *mut IoUringSqe,
        sqes_map_len: usize,
        sq_off: IoSqringOffsets,
        cq_off: IoCqringOffsets,
        sq_mask: u32,
        sq_entries: u32,
        cq_mask: u32,
        /// Set `true` before advancing `sq_tail` and cleared only after ALL submitted CQEs are
        /// cleanly reaped. Any error/desync leaves the ring permanently poisoned so callers MUST
        /// discard it instead of reaping stale CQEs into new buffers (prevents kernel DMA UAF!).
        poisoned: bool,
        /// Monotonic 32-bit batch generation encoded into the upper 32 bits of `sqe.user_data`.
        batch_gen: u32,
    }

    // SAFETY: `IoUringRing` owns its file descriptor and kernel ring mappings exclusively; moving
    // ownership across threads is safe (all ring operations require `&mut self`).
    unsafe impl Send for IoUringRing {}

    impl IoUringRing {
        /// Create a new Linux `io_uring` ring with `entries` SQ slots (rounded up by the kernel).
        ///
        /// Maps SQ/CQ/SQE rings with `PROT_READ | PROT_WRITE` and `MAP_SHARED | MAP_POPULATE`,
        /// cleaning up all partial mappings and closing `ring_fd` if any setup step fails.
        pub fn try_new(entries: u32) -> io::Result<Self> {
            if entries == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "io_uring entries must be > 0",
                ));
            }
            #[cfg(test)]
            if READ_ERRNO.get().is_some() {
                // No descriptor or mappings. submit_and_wait_chunk intercepts this
                // sentinel before touching any SQ/CQ memory.
                return Ok(Self {
                    ring_fd: -1,
                    sq_ptr: ptr::null_mut(),
                    sq_map_len: 0,
                    cq_ptr: ptr::null_mut(),
                    cq_map_len: 0,
                    sqes_ptr: ptr::null_mut(),
                    sqes_map_len: 0,
                    sq_off: IoSqringOffsets::default(),
                    cq_off: IoCqringOffsets::default(),
                    sq_mask: 0,
                    sq_entries: entries,
                    cq_mask: 0,
                    poisoned: false,
                    batch_gen: 1,
                });
            }
            // On other Unix hosts the Linux implementation is compiled only
            // for the injected tests. Never issue Linux syscalls there.
            #[cfg(test)]
            if !cfg!(target_os = "linux") {
                return Err(io::ErrorKind::Unsupported.into());
            }
            let mut params = IoUringParams::default();
            // SAFETY: Direct Linux `io_uring_setup` syscall with zero-initialized UAPI struct.
            let fd_ret = unsafe {
                syscall(
                    SYS_IO_URING_SETUP,
                    entries as i64,
                    &mut params as *mut IoUringParams,
                )
            };
            if fd_ret < 0 {
                return Err(io::Error::last_os_error());
            }
            let ring_fd = fd_ret as RawFd;

            let sq_ring_sz = (params.sq_off.array as usize)
                .checked_add((params.sq_entries as usize).saturating_mul(std::mem::size_of::<u32>()))
                .ok_or_else(|| {
                    // SAFETY: `ring_fd` is valid and owned here.
                    unsafe { close(ring_fd) };
                    io::Error::new(io::ErrorKind::InvalidData, "io_uring SQ ring size overflow")
                })?;
            let cq_ring_sz = (params.cq_off.cqes as usize)
                .checked_add(
                    (params.cq_entries as usize).saturating_mul(std::mem::size_of::<IoUringCqe>()),
                )
                .ok_or_else(|| {
                    // SAFETY: `ring_fd` is valid and owned here.
                    unsafe { close(ring_fd) };
                    io::Error::new(io::ErrorKind::InvalidData, "io_uring CQ ring size overflow")
                })?;
            let sqes_map_len = (params.sq_entries as usize)
                .checked_mul(std::mem::size_of::<IoUringSqe>())
                .ok_or_else(|| {
                    // SAFETY: `ring_fd` is valid and owned here.
                    unsafe { close(ring_fd) };
                    io::Error::new(io::ErrorKind::InvalidData, "io_uring SQE array size overflow")
                })?;

            let single_mmap = (params.features & IORING_FEAT_SINGLE_MMAP) != 0;
            let sq_map_len = if single_mmap {
                sq_ring_sz.max(cq_ring_sz)
            } else {
                sq_ring_sz
            };

            let mmap_flags = MAP_SHARED | MAP_POPULATE;
            // SAFETY: Valid `ring_fd` with kernel-reported size and UAPI offset.
            let sq_raw = unsafe {
                mmap(
                    ptr::null_mut(),
                    sq_map_len,
                    PROT_READ | PROT_WRITE,
                    mmap_flags,
                    ring_fd,
                    IORING_OFF_SQ_RING,
                )
            };
            if sq_raw == MAP_FAILED || sq_raw.is_null() {
                let err = io::Error::last_os_error();
                // SAFETY: `ring_fd` was returned by `io_uring_setup`.
                unsafe { close(ring_fd) };
                return Err(err);
            }

            let (cq_raw, cq_map_len) = if single_mmap {
                (sq_raw, 0usize)
            } else {
                // SAFETY: Valid `ring_fd` and kernel-reported CQ ring size.
                let cq = unsafe {
                    mmap(
                        ptr::null_mut(),
                        cq_ring_sz,
                        PROT_READ | PROT_WRITE,
                        mmap_flags,
                        ring_fd,
                        IORING_OFF_CQ_RING,
                    )
                };
                if cq == MAP_FAILED || cq.is_null() {
                    let err = io::Error::last_os_error();
                    // SAFETY: Clean up partial SQ mmap and close fd.
                    unsafe {
                        munmap(sq_raw, sq_map_len);
                        close(ring_fd);
                    }
                    return Err(err);
                }
                (cq, cq_ring_sz)
            };

            // SAFETY: Valid `ring_fd` and kernel-reported SQE array size.
            let sqes_raw = unsafe {
                mmap(
                    ptr::null_mut(),
                    sqes_map_len,
                    PROT_READ | PROT_WRITE,
                    mmap_flags,
                    ring_fd,
                    IORING_OFF_SQES,
                )
            };
            if sqes_raw == MAP_FAILED || sqes_raw.is_null() {
                let err = io::Error::last_os_error();
                // SAFETY: Clean up all prior mmaps and close fd.
                unsafe {
                    if cq_map_len > 0 {
                        munmap(cq_raw, cq_map_len);
                    }
                    munmap(sq_raw, sq_map_len);
                    close(ring_fd);
                }
                return Err(err);
            }

            let sq_ptr = sq_raw as *mut u8;
            let cq_ptr = cq_raw as *mut u8;
            // SAFETY: `ring_mask` offsets are guaranteed inside the kernel-mapped SQ/CQ rings.
            let (sq_mask, cq_mask) = unsafe {
                let sm = ptr::read(sq_ptr.add(params.sq_off.ring_mask as usize) as *const u32);
                let cm = ptr::read(cq_ptr.add(params.cq_off.ring_mask as usize) as *const u32);
                (sm, cm)
            };

            Ok(Self {
                ring_fd,
                sq_ptr,
                sq_map_len,
                cq_ptr,
                cq_map_len,
                sqes_ptr: sqes_raw as *mut IoUringSqe,
                sqes_map_len,
                sq_off: params.sq_off,
                cq_off: params.cq_off,
                sq_mask,
                sq_entries: params.sq_entries,
                cq_mask,
                poisoned: false,
                batch_gen: 1,
            })
        }

        /// Returns `true` if a prior submission failed mid-flight and this ring MUST be discarded.
        #[inline]
        pub fn is_poisoned(&self) -> bool {
            self.poisoned
        }

        /// Number of SQ slots supported in a single submission batch.
        #[inline]
        pub fn sq_entries(&self) -> u32 {
            self.sq_entries
        }

        /// Submit up to `self.sq_entries` SQEs in a single `io_uring_enter` syscall and wait for
        /// all completions, returning the `cqe.res` values indexed by `sqe.user_data`.
        fn submit_and_wait_chunk(&mut self, sqes: &[IoUringSqe]) -> io::Result<Vec<i32>> {
            if self.poisoned {
                return Err(io::Error::other(
                    "io_uring ring is poisoned after prior interrupted submission",
                ));
            }
            if sqes.is_empty() {
                return Ok(Vec::new());
            }
            let batch_len = sqes.len() as u32;
            if batch_len > self.sq_entries {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "io_uring submission {} exceeds SQ depth {}",
                        batch_len, self.sq_entries
                    ),
                ));
            }
            #[cfg(test)]
            if self.ring_fd < 0 {
                assert!(sqes.iter().all(|sqe| sqe.opcode == IORING_OP_READ));
                TEST_SQES.set(TEST_SQES.get() + sqes.len());
                return Ok(vec![-READ_ERRNO.get().unwrap(); sqes.len()]);
            }
            let cur_gen = self.batch_gen;
            self.batch_gen = self.batch_gen.wrapping_add(1).max(1);

            // SAFETY: All ring pointers and offsets were validated during `try_new`.
            unsafe {
                let sq_head_ptr = self.sq_ptr.add(self.sq_off.head as usize) as *const AtomicU32;
                let sq_tail_ptr = self.sq_ptr.add(self.sq_off.tail as usize) as *const AtomicU32;
                let sq_array = self.sq_ptr.add(self.sq_off.array as usize) as *mut u32;

                let head = (*sq_head_ptr).load(Ordering::Acquire);
                let mut tail = (*sq_tail_ptr).load(Ordering::Relaxed);
                let in_flight = tail.wrapping_sub(head);
                if in_flight.saturating_add(batch_len) > self.sq_entries {
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "io_uring SQ ring has insufficient free entries",
                    ));
                }

                // Mark ring poisoned BEFORE publishing `sq_tail`; cleared ONLY once every CQE
                // carrying this batch's generation tag has been reaped!
                self.poisoned = true;
                for sqe in sqes {
                    let mut tagged = *sqe;
                    tagged.user_data = ((cur_gen as u64) << 32) | (sqe.user_data & 0xFFFF_FFFF);
                    let slot = (tail & self.sq_mask) as usize;
                    ptr::write(self.sqes_ptr.add(slot), tagged);
                    ptr::write(sq_array.add(slot), slot as u32);
                    tail = tail.wrapping_add(1);
                }
                // Release barrier ensures SQE writes are visible to the kernel before tail update.
                (*sq_tail_ptr).store(tail, Ordering::Release);

                // Submit all SQEs and wait for completions in a single syscall.
                let mut remaining_submit = batch_len;
                while remaining_submit > 0 {
                    let ret = syscall(
                        SYS_IO_URING_ENTER,
                        self.ring_fd as i64,
                        remaining_submit as i64,
                        remaining_submit as i64,
                        IORING_ENTER_GETEVENTS as i64,
                        ptr::null::<c_void>(),
                        0i64,
                    );
                    if ret < 0 {
                        let err = io::Error::last_os_error();
                        if err.raw_os_error() == Some(EINTR) {
                            continue;
                        }
                        return Err(err);
                    }
                    let submitted_now = (ret as u32).min(remaining_submit);
                    remaining_submit -= submitted_now;
                    if submitted_now == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::Interrupted,
                            "io_uring_enter submitted 0 SQEs",
                        ));
                    }
                }

                let cq_head_ptr = self.cq_ptr.add(self.cq_off.head as usize) as *const AtomicU32;
                let cq_tail_ptr = self.cq_ptr.add(self.cq_off.tail as usize) as *const AtomicU32;
                let cqes = self.cq_ptr.add(self.cq_off.cqes as usize) as *const IoUringCqe;

                let mut results = vec![0i32; sqes.len()];
                let mut seen = vec![false; sqes.len()];
                let mut got = 0usize;
                let mut cq_head = (*cq_head_ptr).load(Ordering::Relaxed);
                while got < sqes.len() {
                    // Acquire barrier pairs with kernel Release after populating CQEs.
                    let cq_tail = (*cq_tail_ptr).load(Ordering::Acquire);
                    while cq_head != cq_tail && got < sqes.len() {
                        let cqe = ptr::read(cqes.add((cq_head & self.cq_mask) as usize));
                        cq_head = cq_head.wrapping_add(1);
                        let cqe_gen = (cqe.user_data >> 32) as u32;
                        let idx = (cqe.user_data & 0xFFFF_FFFF) as usize;
                        if cqe_gen != cur_gen || idx >= results.len() || seen[idx] {
                            (*cq_head_ptr).store(cq_head, Ordering::Release);
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "io_uring CQE generation or index mismatch; discarding poisoned ring",
                            ));
                        }
                        seen[idx] = true;
                        results[idx] = cqe.res;
                        got += 1;
                    }
                    // Release barrier informs kernel those CQE slots may be reused.
                    (*cq_head_ptr).store(cq_head, Ordering::Release);

                    if got < sqes.len() {
                        let ret = syscall(
                            SYS_IO_URING_ENTER,
                            self.ring_fd as i64,
                            0i64,
                            (sqes.len() - got) as i64,
                            IORING_ENTER_GETEVENTS as i64,
                            ptr::null::<c_void>(),
                            0i64,
                        );
                        if ret < 0 {
                            let err = io::Error::last_os_error();
                            if err.raw_os_error() == Some(EINTR) {
                                continue;
                            }
                            return Err(err);
                        }
                    }
                }
                self.poisoned = false;
                Ok(results)
            }
        }

        /// Submit a single `IORING_OP_NOP` probe to verify `io_uring_enter` is permitted under
        /// container seccomp policy.
        pub fn probe_nop(&mut self) -> io::Result<()> {
            let sqe = IoUringSqe {
                opcode: IORING_OP_NOP,
                user_data: 0,
                ..IoUringSqe::default()
            };
            let res = self.submit_and_wait_chunk(&[sqe])?;
            let code = res.first().copied().unwrap_or(-1);
            if code < 0 {
                return Err(io::Error::from_raw_os_error(-code));
            }
            Ok(())
        }

        pub(super) fn probe_read(&mut self) -> io::Result<()> {
            use std::os::unix::io::AsRawFd;
            let file = std::fs::File::open("/dev/zero")?;
            self.read_batch(file.as_raw_fd(), &[(0, 1)])?;
            Ok(())
        }

        /// Submit an `IORING_OP_FSYNC` (`IORING_FSYNC_DATASYNC`) barrier directly through `io_uring`.
        pub fn fdatasync(&mut self, fd: RawFd) -> io::Result<()> {
            let sqe = IoUringSqe {
                opcode: IORING_OP_FSYNC,
                fd,
                op_flags: IORING_FSYNC_DATASYNC,
                user_data: 0,
                ..IoUringSqe::default()
            };
            let res = self.submit_and_wait_chunk(&[sqe])?;
            IO_URING_BATCHES_SUBMITTED.fetch_add(1, Ordering::Relaxed);
            IO_URING_SQES_SUBMITTED.fetch_add(1, Ordering::Relaxed);
            let code = res.first().copied().unwrap_or(-1);
            if code < 0 {
                return Err(io::Error::from_raw_os_error(-code));
            }
            Ok(())
        }

        /// Execute a batch of `(offset, len)` reads against `fd` using `IORING_OP_READ` (opcode 22).
        ///
        /// Chunks transparently when `requests.len() > self.sq_entries`, preserves exact request
        /// ordering via `user_data`, completes short reads cleanly, and surfaces negative `cqe.res`
        /// as OS errors.
        pub fn read_batch(
            &mut self,
            fd: RawFd,
            requests: &[(u64, usize)],
        ) -> io::Result<Vec<Vec<u8>>> {
            if self.poisoned {
                return Err(io::Error::other(
                    "io_uring ring is poisoned after prior interrupted submission",
                ));
            }
            validate_ranges(requests)?;
            if requests.is_empty() {
                return Ok(Vec::new());
            }

            let max_chunk = (self.sq_entries as usize).max(1);
            let mut all_results: Vec<Vec<u8>> = vec![Vec::new(); requests.len()];

            let mut chunk_start = 0usize;
            while chunk_start < requests.len() {
                let chunk_end = (chunk_start + max_chunk).min(requests.len());
                let chunk = &requests[chunk_start..chunk_end];

                // Build SQEs for non-zero-length reads while keeping original indices.
                let mut orig_indices: Vec<usize> = Vec::with_capacity(chunk.len());
                let mut chunk_bufs: Vec<Vec<u8>> = Vec::with_capacity(chunk.len());
                let mut sqes: Vec<IoUringSqe> = Vec::with_capacity(chunk.len());

                for (local_i, &(off, len)) in chunk.iter().enumerate() {
                    if len == 0 {
                        continue;
                    }
                    let sub_idx = sqes.len();
                    let mut buf = vec![0u8; len];
                    sqes.push(IoUringSqe {
                        opcode: IORING_OP_READ,
                        fd,
                        off,
                        addr: buf.as_mut_ptr() as u64,
                        len: len as u32,
                        user_data: sub_idx as u64,
                        ..IoUringSqe::default()
                    });
                    orig_indices.push(chunk_start + local_i);
                    chunk_bufs.push(buf);
                }

                if !sqes.is_empty() {
                    let cqe_res = match self.submit_and_wait_chunk(&sqes) {
                        Ok(r) => r,
                        Err(e) => {
                            // Never free buffers while kernel DMA ops may still be in flight after
                            // `sq_tail` was published (including on `WouldBlock`/`InvalidInput`!).
                            if self.poisoned {
                                std::mem::forget(chunk_bufs);
                            }
                            return Err(e);
                        }
                    };
                    IO_URING_BATCHES_SUBMITTED.fetch_add(1, Ordering::Relaxed);
                    IO_URING_SQES_SUBMITTED.fetch_add(sqes.len() as u64, Ordering::Relaxed);

                    for ((orig_idx, mut buf), res) in orig_indices
                        .into_iter()
                        .zip(chunk_bufs)
                        .zip(cqe_res)
                    {
                        if res < 0 {
                            return Err(io::Error::from_raw_os_error(-res));
                        }
                        let (req_off, req_len) = requests[orig_idx];
                        let got = res as usize;
                        if got == 0 {
                            return Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                format!(
                                    "io_uring read hit EOF at offset {req_off} (wanted {req_len} bytes)"
                                ),
                            ));
                        }
                        if got < req_len {
                            pread_exact_fd(fd, &mut buf[got..], req_off + got as u64)?;
                        }
                        all_results[orig_idx] = buf;
                    }
                }

                chunk_start = chunk_end;
            }

            Ok(all_results)
        }
    }

    impl Drop for IoUringRing {
        fn drop(&mut self) {
            // SAFETY: Close `ring_fd` BEFORE unmapping SQ/CQ/SQE rings so kernel teardown
            // finishes prior to releasing user mappings.
            unsafe {
                if self.ring_fd >= 0 {
                    let _ = close(self.ring_fd);
                    self.ring_fd = -1;
                }
                if !self.sqes_ptr.is_null() && self.sqes_map_len > 0 {
                    let _ = munmap(self.sqes_ptr as *mut c_void, self.sqes_map_len);
                }
                if !self.cq_ptr.is_null() && self.cq_map_len > 0 {
                    let _ = munmap(self.cq_ptr as *mut c_void, self.cq_map_len);
                }
                if !self.sq_ptr.is_null() && self.sq_map_len > 0 {
                    let _ = munmap(self.sq_ptr as *mut c_void, self.sq_map_len);
                }
            }
        }
    }

    static KERNEL_PROBE: OnceLock<bool> = OnceLock::new();

    pub fn probe_kernel_io_uring() -> bool {
        *KERNEL_PROBE.get_or_init(|| {
            IoUringRing::try_new(16)
                .and_then(|mut ring| ring.probe_read())
                .is_ok()
        })
    }
}

#[cfg(any(target_os = "linux", all(test, unix)))]
pub use linux_impl::{IoUringRing, SYS_IO_URING_ENTER, SYS_IO_URING_REGISTER, SYS_IO_URING_SETUP};

/// Returns `true` iff Linux kernel `io_uring` is supported and enabled in the current process.
///
/// - Always returns `false` when `TRAJECTDB_DISABLE_IO_URING=1` is set in the environment.
/// - On Linux, probes `io_uring_setup` + `IORING_OP_READ` once and caches the result in `OnceLock`.
/// - Always returns `false` on macOS and other non-Linux platforms.
#[inline]
pub fn io_uring_available() -> bool {
    #[cfg(all(test, unix))]
    if linux_impl::READ_ERRNO.get().is_some() {
        return true;
    }
    if is_io_uring_disabled_by_env() {
        return false;
    }
    #[cfg(any(target_os = "linux", all(test, unix)))]
    {
        linux_impl::probe_kernel_io_uring()
    }
    #[cfg(not(any(target_os = "linux", all(test, unix))))]
    {
        false
    }
}

// ── Thread-Safe Cross-Platform `BatchedNvmeReader` & Thread-Local Entrypoint ─────────────────────

/// Thread-safe batched NVMe range reader holding a reusable Linux `io_uring` ring (when supported
/// and enabled) with automatic fallback to positioned `pread` on macOS or restricted kernels.
pub struct BatchedNvmeReader {
    #[cfg(any(target_os = "linux", all(test, unix)))]
    ring: std::sync::Mutex<Option<IoUringRing>>,
    ring_depth: u32,
    force_fallback: bool,
}

impl Default for BatchedNvmeReader {
    fn default() -> Self {
        Self::new(DEFAULT_RING_DEPTH)
    }
}

impl BatchedNvmeReader {
    /// Create a `BatchedNvmeReader` with the requested `io_uring` ring depth (clamped to a power
    /// of two in `8..=1024`). Falls back transparently to `pread` if `io_uring` is unavailable.
    pub fn new(ring_depth: u32) -> Self {
        let depth = ring_depth.clamp(8, 1024).next_power_of_two();
        #[cfg(any(target_os = "linux", all(test, unix)))]
        let ring = if io_uring_available() {
            IoUringRing::try_new(depth).ok()
        } else {
            None
        };
        Self {
            #[cfg(any(target_os = "linux", all(test, unix)))]
            ring: std::sync::Mutex::new(ring),
            ring_depth: depth,
            force_fallback: false,
        }
    }

    /// Create a `BatchedNvmeReader` explicitly forced onto the `pread` fallback path.
    pub fn new_fallback_only() -> Self {
        Self {
            #[cfg(any(target_os = "linux", all(test, unix)))]
            ring: std::sync::Mutex::new(None),
            ring_depth: DEFAULT_RING_DEPTH,
            force_fallback: true,
        }
    }

    /// Configured ring depth for batched submissions.
    #[inline]
    pub fn ring_depth(&self) -> u32 {
        self.ring_depth
    }

    /// Returns `true` when this reader currently has an active `io_uring` ring and is enabled.
    #[inline]
    pub fn is_using_io_uring(&self) -> bool {
        if self.force_fallback || is_io_uring_disabled_by_env() {
            return false;
        }
        #[cfg(any(target_os = "linux", all(test, unix)))]
        {
            self.ring.lock().map(|g| g.is_some()).unwrap_or(false)
        }
        #[cfg(not(any(target_os = "linux", all(test, unix))))]
        {
            false
        }
    }

    /// Read multiple `(offset, len)` ranges from `file`, batching into a single `io_uring_enter`
    /// syscall on Linux when `ranges.len() >= 2` and falling back seamlessly to `pread` otherwise.
    pub fn read_ranges(&self, file: &File, ranges: &[(u64, usize)]) -> io::Result<Vec<Vec<u8>>> {
        validate_ranges(ranges)?;
        if ranges.is_empty() {
            return Ok(Vec::new());
        }
        #[cfg(any(target_os = "linux", all(test, unix)))]
        {
            use std::os::unix::io::AsRawFd;
            if ranges.len() >= 2
                && !self.force_fallback
                && !is_io_uring_disabled_by_env()
                && let Ok(mut guard) = self.ring.lock()
                && let Some(ref mut ring) = *guard
            {
                match ring.read_batch(file.as_raw_fd(), ranges) {
                    Ok(bufs) => return Ok(bufs),
                    Err(e) if linux_impl::is_ring_unavailable_error(&e) => {
                        *guard = None;
                    }
                    Err(e) if ring.is_poisoned() => {
                        *guard = None;
                        return Err(e);
                    }
                    // All CQEs were reaped. Release the lock before retrying the
                    // full batch so pread determines the filesystem error, if any.
                    Err(_) => {}
                }
            }
        }
        read_ranges_pread(file, ranges)
    }
}

/// Read multiple `(offset, len)` byte ranges from `file` with zero-contention thread-local
/// `io_uring` batching on Linux (`ranges.len() >= 2` and `io_uring_available()`) and seamless
/// positioned `pread` fallback on macOS or restricted containers.
pub fn read_ranges_batched(file: &File, ranges: &[(u64, usize)]) -> io::Result<Vec<Vec<u8>>> {
    validate_ranges(ranges)?;
    if ranges.is_empty() {
        return Ok(Vec::new());
    }
    #[cfg(any(target_os = "linux", all(test, unix)))]
    {
        use std::cell::RefCell;
        use std::os::unix::io::AsRawFd;

        // Per-thread reusable ring eliminates both mutex contention and per-query ring setup!
        enum ThreadRingState {
            Uninit,
            Active(IoUringRing),
            Unavailable,
        }
        thread_local! {
            static TL_RING: RefCell<ThreadRingState> = const { RefCell::new(ThreadRingState::Uninit) };
        }

        if ranges.len() >= 2 && io_uring_available() {
            let attempt = TL_RING.with(|cell| {
                let mut state = cell.borrow_mut();
                if matches!(*state, ThreadRingState::Uninit) {
                    match IoUringRing::try_new(DEFAULT_RING_DEPTH) {
                        Ok(ring) => *state = ThreadRingState::Active(ring),
                        Err(_) => *state = ThreadRingState::Unavailable,
                    }
                }
                if let ThreadRingState::Active(ref mut ring) = *state {
                    match ring.read_batch(file.as_raw_fd(), ranges) {
                        Ok(bufs) => Some(Ok(bufs)),
                        Err(e) if linux_impl::is_ring_unavailable_error(&e) => {
                            *state = ThreadRingState::Unavailable;
                            None
                        }
                        Err(e) if ring.is_poisoned() => {
                            *state = ThreadRingState::Uninit;
                            Some(Err(e))
                        }
                        Err(_) => None,
                    }
                } else {
                    None
                }
            });
            if let Some(res) = attempt {
                return res;
            }
        }
    }
    read_ranges_pread(file, ranges)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::mem::{offset_of, size_of};
    use std::sync::Mutex;

    static ENV_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn make_temp_file(tag: &str, size: usize) -> (std::path::PathBuf, Vec<u8>) {
        let path = std::env::temp_dir().join(format!(
            "trajectdb_io_uring_test_{}_{}_{}.bin",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let mut payload = Vec::with_capacity(size);
        let mut state = 0x9E37_79B9_7F4A_7C15u64 ^ (size as u64);
        for _ in 0..size {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            payload.push((state >> 56) as u8);
        }
        let mut f = File::create(&path).expect("create temp test file");
        f.write_all(&payload).expect("write temp test file");
        f.sync_data().expect("sync temp test file");
        (path, payload)
    }

    #[test]
    fn test_linux_uapi_abi_struct_sizes_and_offsets() {
        assert_eq!(size_of::<IoSqringOffsets>(), 40);
        assert_eq!(size_of::<IoCqringOffsets>(), 40);
        assert_eq!(size_of::<IoUringParams>(), 120);
        assert_eq!(size_of::<IoUringSqe>(), 64);
        assert_eq!(size_of::<IoUringCqe>(), 16);

        assert_eq!(offset_of!(IoUringParams, sq_off), 40);
        assert_eq!(offset_of!(IoUringParams, cq_off), 80);

        assert_eq!(offset_of!(IoUringSqe, opcode), 0);
        assert_eq!(offset_of!(IoUringSqe, flags), 1);
        assert_eq!(offset_of!(IoUringSqe, ioprio), 2);
        assert_eq!(offset_of!(IoUringSqe, fd), 4);
        assert_eq!(offset_of!(IoUringSqe, off), 8);
        assert_eq!(offset_of!(IoUringSqe, addr), 16);
        assert_eq!(offset_of!(IoUringSqe, len), 24);
        assert_eq!(offset_of!(IoUringSqe, op_flags), 28);
        assert_eq!(offset_of!(IoUringSqe, user_data), 32);
        assert_eq!(offset_of!(IoUringSqe, buf_index), 40);
        assert_eq!(offset_of!(IoUringSqe, personality), 42);
        assert_eq!(offset_of!(IoUringSqe, splice_fd_in), 44);
        assert_eq!(offset_of!(IoUringSqe, addr3), 48);
        assert_eq!(offset_of!(IoUringSqe, resv), 56);

        assert_eq!(offset_of!(IoUringCqe, user_data), 0);
        assert_eq!(offset_of!(IoUringCqe, res), 8);
        assert_eq!(offset_of!(IoUringCqe, flags), 12);
    }

    #[test]
    fn test_batched_multi_range_read_exactness_empty_single_and_64_ranges() {
        let (path, expected) = make_temp_file("multi", 128 * 1024);
        let file = File::open(&path).unwrap();
        let reader = BatchedNvmeReader::default();

        // 1. Empty batch
        assert!(read_ranges_batched(&file, &[]).unwrap().is_empty());
        assert!(reader.read_ranges(&file, &[]).unwrap().is_empty());

        // 2. Single range + zero-length range
        let single = read_ranges_batched(&file, &[(1234, 517)]).unwrap();
        assert_eq!(single.len(), 1);
        assert_eq!(single[0], expected[1234..1234 + 517]);
        let zero_len = read_ranges_batched(&file, &[(100, 0), (200, 17), (300, 0)]).unwrap();
        assert_eq!(zero_len[0], Vec::<u8>::new());
        assert_eq!(zero_len[1], expected[200..217]);
        assert_eq!(zero_len[2], Vec::<u8>::new());

        // 3. 64 non-contiguous, out-of-order ranges (including unaligned offsets & overlapping reads)
        let mut ranges = Vec::with_capacity(64);
        for i in 0..64usize {
            let off = (((63 - i) * 1973 + 17) % (expected.len() - 1024)) as u64;
            let len = ((i * 37) % 997) + 1;
            ranges.push((off, len));
        }
        let got_batched = read_ranges_batched(&file, &ranges).unwrap();
        let got_reader = reader.read_ranges(&file, &ranges).unwrap();
        let got_fallback = BatchedNvmeReader::new_fallback_only()
            .read_ranges(&file, &ranges)
            .unwrap();
        assert_eq!(got_batched.len(), 64);
        assert_eq!(got_batched, got_reader);
        assert_eq!(got_batched, got_fallback);
        for (idx, &(off, len)) in ranges.iter().enumerate() {
            let start = off as usize;
            assert_eq!(
                got_batched[idx],
                expected[start..start + len],
                "mismatch at range {idx} ({off}, {len})"
            );
        }

        // 4. Batch larger than default ring depth (96 ranges -> multi-chunk submission)
        let mut big_ranges = Vec::with_capacity(96);
        for i in 0..96usize {
            let off = ((i * 1117 + 3) % (expected.len() - 256)) as u64;
            let len = (i % 200) + 1;
            big_ranges.push((off, len));
        }
        let got_big = read_ranges_batched(&file, &big_ranges).unwrap();
        assert_eq!(got_big.len(), 96);
        for (idx, &(off, len)) in big_ranges.iter().enumerate() {
            assert_eq!(got_big[idx], expected[off as usize..off as usize + len]);
        }

        let _ = std::fs::remove_file(&path);
    }

    #[cfg(unix)]
    #[test]
    fn tra116_probe_exercises_read_opcode() {
        let _guard = ENV_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        linux_impl::READ_ERRNO.set(Some(22));
        let mut ring = IoUringRing::try_new(16).unwrap();
        assert_eq!(ring.probe_read().unwrap_err().raw_os_error(), Some(22));
        assert_eq!(linux_impl::TEST_SQES.get(), 1);
        linux_impl::READ_ERRNO.set(None);
    }

    #[cfg(unix)]
    fn injected_read_error(reader: bool, errno: i32, unsupported: bool) {
        let _guard = ENV_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::thread::spawn(move || {
            let (path, _) = make_temp_file("read_cqe", 4096);
            let file = File::open(&path).unwrap();
            std::fs::remove_file(path).unwrap();
            linux_impl::READ_ERRNO.set(Some(errno));
            let owned = reader.then(BatchedNvmeReader::default);
            let read = |ranges: &[(u64, usize)]| match &owned {
                Some(reader) => reader.read_ranges(&file, ranges),
                None => read_ranges_batched(&file, ranges),
            };
            let ranges = [(2, 64), (9, 0), (1, 35)];
            let expected = read_ranges_pread(&file, &ranges).unwrap();
            let first = read(&ranges);
            assert_eq!(linux_impl::TEST_SQES.get(), 2);
            assert_eq!(first.unwrap(), expected);
            let before = io_uring_sqes_submitted();
            assert_eq!(read(&ranges).unwrap(), expected);
            let after = io_uring_sqes_submitted();
            // This thread's count is exact even when unrelated tests submit I/O.
            assert_eq!(linux_impl::TEST_SQES.get(), if unsupported { 2 } else { 4 });
            if unsupported && !cfg!(target_os = "linux") {
                // On non-Linux hosts only these serialized tests can submit.
                assert_eq!(after, before);
            }
            eprintln!("reader={reader} errno={errno} process SQEs before/after second read {before}/{after}");
            if let Some(reader) = &owned {
                assert_eq!(reader.is_using_io_uring(), !unsupported);
            }
            let failed = read(&[(0, 3), (4095, 2)]).unwrap_err();
            assert_eq!(failed.kind(), io::ErrorKind::UnexpectedEof);
        })
        .join()
        .unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn tra116_thread_local_falls_back_and_disables_unsupported_reads() {
        for errno in [22, 95] {
            injected_read_error(false, errno, true);
        }
        injected_read_error(false, 5, false);
    }

    #[cfg(unix)]
    #[test]
    fn tra116_owned_reader_falls_back_and_disables_unsupported_reads() {
        for errno in [22, 95] {
            injected_read_error(true, errno, true);
        }
        injected_read_error(true, 5, false);
    }

    #[test]
    fn test_batched_read_eof_and_overflow_and_cap_errors() {
        let (path, _data) = make_temp_file("errors", 4096);
        let file = File::open(&path).unwrap();

        // Past EOF (starts before EOF, extends beyond EOF)
        let err_eof = read_ranges_batched(&file, &[(0, 16), (4080, 32)]).unwrap_err();
        assert_eq!(err_eof.kind(), io::ErrorKind::UnexpectedEof);

        // Starts completely past EOF
        let err_past = read_ranges_batched(&file, &[(8192, 8)]).unwrap_err();
        assert_eq!(err_past.kind(), io::ErrorKind::UnexpectedEof);

        // u64 offset + len overflow
        let err_ovf = read_ranges_batched(&file, &[(u64::MAX - 4, 16)]).unwrap_err();
        assert_eq!(err_ovf.kind(), io::ErrorKind::InvalidInput);

        // Exceeds MAX_SINGLE_READ_BYTES cap
        let err_cap =
            read_ranges_batched(&file, &[(0, MAX_SINGLE_READ_BYTES + 1)]).unwrap_err();
        assert_eq!(err_cap.kind(), io::ErrorKind::InvalidInput);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn test_disable_io_uring_env_fallback() {
        let _guard = ENV_TEST_LOCK.lock().unwrap();
        let prev = std::env::var(DISABLE_IO_URING_ENV).ok();
        // SAFETY: Serialized by `ENV_TEST_LOCK` within unit test process.
        unsafe {
            std::env::set_var(DISABLE_IO_URING_ENV, "1");
        }
        assert!(!io_uring_available());
        let reader = BatchedNvmeReader::new(32);
        assert!(!reader.is_using_io_uring());

        let (path, expected) = make_temp_file("disable_env", 8192);
        let file = File::open(&path).unwrap();
        let ranges = [(0u64, 64), (1024, 128), (7900, 100)];
        let got = read_ranges_batched(&file, &ranges).unwrap();
        for (i, &(off, len)) in ranges.iter().enumerate() {
            assert_eq!(got[i], expected[off as usize..off as usize + len]);
        }
        let _ = std::fs::remove_file(&path);

        // Restore previous env value cleanly
        // SAFETY: Serialized by `ENV_TEST_LOCK` within unit test process.
        unsafe {
            match prev {
                Some(v) => std::env::set_var(DISABLE_IO_URING_ENV, v),
                None => std::env::remove_var(DISABLE_IO_URING_ENV),
            }
        }
    }
}
