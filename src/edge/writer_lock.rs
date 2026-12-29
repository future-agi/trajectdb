//! Native Edge writer ownership. The snapshot inode changes on every checkpoint, so
//! lock a stable sibling instead. Never unlink it: the kernel lock, not the file's
//! existence, denotes ownership and is released even on process termination.

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{atomic::{AtomicPtr, Ordering}, Mutex};

use crate::error::{DbError, Result};

struct WriterRegistry {
    pid: u32,
    paths: Mutex<HashSet<PathBuf>>,
}

// This pointer is deliberately replaced in a fork child before touching the inherited mutex.
// The old allocation is intentionally retained so a concurrent parent thread never observes freed state.
static WRITER_REGISTRY: AtomicPtr<WriterRegistry> = AtomicPtr::new(std::ptr::null_mut());

fn writer_registry() -> &'static WriterRegistry {
    let pid = std::process::id();
    loop {
        let current = WRITER_REGISTRY.load(Ordering::Acquire);
        if current.is_null() {
            let fresh = Box::into_raw(Box::new(WriterRegistry {
                pid,
                paths: Mutex::new(HashSet::new()),
            }));
            if WRITER_REGISTRY
                .compare_exchange(current, fresh, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                // SAFETY: the allocation is retained for the life of this process.
                return unsafe { &*fresh };
            }
            // SAFETY: no thread can have observed this failed CAS allocation.
            unsafe { drop(Box::from_raw(fresh)); }
            continue;
        }
        // SAFETY: registry allocations are intentionally never freed.
        let registry = unsafe { &*current };
        if registry.pid == pid {
            return registry;
        }
        let fresh = Box::into_raw(Box::new(WriterRegistry {
            pid,
            paths: Mutex::new(HashSet::new()),
        }));
        if WRITER_REGISTRY
            .compare_exchange(current, fresh, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            // SAFETY: the child replaced the inherited registry before any mutex access.
            return unsafe { &*fresh };
        }
        // SAFETY: no thread can have observed this failed CAS allocation.
        unsafe { drop(Box::from_raw(fresh)); }
    }
}

pub(super) struct WriterLock {
    pub(super) path: PathBuf,
    _file: File,
    /// The process that took the lock. After `fork` the child holds a copy of this value and a
    /// descriptor that shares the lock, but the lock still belongs to the parent.
    owner_pid: u32,
}

impl WriterLock {
    pub(super) fn acquire(path: &Path) -> Result<Self> {
        let path = match fs::canonicalize(path) {
            Ok(path) => path,
            Err(e) if e.kind() == io::ErrorKind::NotFound && !path.is_symlink() => {
                // A first open must reserve the same name as a reopen after creation.
                let name = path.file_name().ok_or(e)?;
                let parent = path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or(Path::new("."));
                fs::create_dir_all(parent)?;
                fs::canonicalize(parent)?.join(name)
            }
            Err(e) => return Err(e.into()),
        };
        let mut sidecar = path.as_os_str().to_owned();
        sidecar.push(".lock");
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(sidecar)?;
        let mut held = writer_registry()
            .paths
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        // Check this process's set first: a second open here would also fail the OS lock.
        if held.contains(&path) {
            return Err(DbError::Storage(format!(
                "'{}' is already open in this process",
                path.display()
            )));
        }
        if !try_exclusive(&file)? {
            return Err(DbError::Storage(format!(
                "'{}' is already open by another process (its lock file is held)",
                path.display()
            )));
        }
        held.insert(path.clone());
        Ok(Self {
            path,
            _file: file,
            owner_pid: std::process::id(),
        })
    }
}

impl Drop for WriterLock {
    fn drop(&mut self) {
        if std::process::id() != self.owner_pid {
            // Forked child: an unlock here would release the lock of the parent, so only close
            // the descriptor. Another thread may have held the mutex at fork time; do not wait.
            if let Ok(mut held) = writer_registry().paths.try_lock() {
                held.remove(&self.path);
            }
            return;
        }
        if let Ok(mut held) = writer_registry().paths.lock() {
            // Release the OS lock explicitly before making the path re-acquirable:
            // closing the fd alone leaves flock held if a concurrent fork() child
            // has not yet executed execve(), and drop() runs before _file closes.
            release_exclusive(&self._file);
            held.remove(&self.path);
        } else {
            release_exclusive(&self._file);
        }
    }
}

// std::fs::File::try_lock requires Rust 1.89; Edge supports 1.88 without dependencies.
#[cfg(unix)]
fn try_exclusive(file: &File) -> io::Result<bool> {
    use std::os::fd::AsRawFd;
    unsafe extern "C" {
        fn flock(fd: i32, operation: i32) -> i32;
    }
    const LOCK_EX: i32 = 2;
    const LOCK_NB: i32 = 4;
    // SAFETY: the borrowed file keeps the descriptor open throughout the call.
    if unsafe { flock(file.as_raw_fd(), LOCK_EX | LOCK_NB) } == 0 {
        return Ok(true);
    }
    let err = io::Error::last_os_error();
    if err.kind() == io::ErrorKind::WouldBlock {
        Ok(false)
    } else {
        Err(err)
    }
}

#[cfg(unix)]
fn release_exclusive(file: &File) {
    use std::os::fd::AsRawFd;
    unsafe extern "C" {
        fn flock(fd: i32, operation: i32) -> i32;
    }
    const LOCK_UN: i32 = 8;
    // SAFETY: the borrowed file keeps the descriptor open throughout the call.
    let _ = unsafe { flock(file.as_raw_fd(), LOCK_UN) };
}

#[cfg(windows)]
fn try_exclusive(file: &File) -> io::Result<bool> {
    use std::os::windows::io::{AsRawHandle, RawHandle};
    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        event: RawHandle,
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LockFileEx(
            file: RawHandle,
            flags: u32,
            reserved: u32,
            len_low: u32,
            len_high: u32,
            overlapped: *mut Overlapped,
        ) -> i32;
    }
    const LOCKFILE_FAIL_IMMEDIATELY: u32 = 1;
    const LOCKFILE_EXCLUSIVE_LOCK: u32 = 2;
    const ERROR_LOCK_VIOLATION: i32 = 33;
    let flags = LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY;
    let mut offset = Overlapped {
        internal: 0,
        internal_high: 0,
        offset: 0,
        offset_high: 0,
        event: std::ptr::null_mut(),
    };
    // SAFETY: the handle is synchronous and live, and the zeroed OVERLAPPED
    // remains valid for the non-blocking call. All writers lock byte zero.
    if unsafe { LockFileEx(file.as_raw_handle(), flags, 0, 1, 0, &mut offset) } != 0 {
        return Ok(true);
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(ERROR_LOCK_VIOLATION) {
        Ok(false)
    } else {
        Err(err)
    }
}

#[cfg(windows)]
fn release_exclusive(file: &File) {
    use std::os::windows::io::{AsRawHandle, RawHandle};
    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        event: RawHandle,
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn UnlockFileEx(
            file: RawHandle,
            reserved: u32,
            len_low: u32,
            len_high: u32,
            overlapped: *mut Overlapped,
        ) -> i32;
    }
    let mut offset = Overlapped {
        internal: 0,
        internal_high: 0,
        offset: 0,
        offset_high: 0,
        event: std::ptr::null_mut(),
    };
    // SAFETY: the handle is synchronous and live, and the zeroed OVERLAPPED
    // remains valid for the call. All writers lock byte zero.
    let _ = unsafe { UnlockFileEx(file.as_raw_handle(), 0, 1, 0, &mut offset) };
}

#[cfg(not(any(unix, windows)))]
fn try_exclusive(_file: &File) -> io::Result<bool> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(not(any(unix, windows)))]
fn release_exclusive(_file: &File) {}

#[cfg(all(test, any(unix, windows)))]
mod tests {
    use std::fs::{self, OpenOptions};
    use std::path::Path;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[cfg(unix)]
    use super::writer_registry;
    use super::{WriterLock, try_exclusive};

    fn refusal(path: &Path) -> String {
        match WriterLock::acquire(path) {
            Ok(_) => panic!("a second writer for '{}' must be refused", path.display()),
            Err(e) => e.to_string(),
        }
    }

    #[test]
    fn owner_close_releases_the_lock_while_a_descriptor_copy_is_open() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir()
            .join(format!("edge_writer_lock_copy_{}_{stamp}", std::process::id()));
        fs::create_dir(&dir).expect("create test directory");
        let path = dir.join("demo.tedge");
        let owner = WriterLock::acquire(&path).expect("first writer");
        // A child between fork and execve holds such a copy of the descriptor.
        let copy = owner._file.try_clone().expect("copy descriptor");
        drop(owner);
        let next = WriterLock::acquire(&path).expect("released by its owner");
        drop(next);
        drop(copy);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn fork_child_rebases_registry_after_mutex_held_at_fork() {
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
            "edge_writer_lock_pid_registry_{}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create test directory");
        let path = dir.join("fork.tedge");
        let owner = WriterLock::acquire(&path).expect("parent writer");
        let registry_guard = writer_registry().paths.lock().expect("registry lock");
        let mut child_ready = [0i32; 2];
        let mut parent_released = [0i32; 2];
        // SAFETY: `pipe` receives a valid pointer to two writable file descriptors.
        assert_eq!(unsafe { pipe(child_ready.as_mut_ptr()) }, 0);
        // SAFETY: `pipe` receives a valid pointer to two writable file descriptors.
        assert_eq!(unsafe { pipe(parent_released.as_mut_ptr()) }, 0);

        // SAFETY: the child uses only async-signal-safe operations until _exit, apart from the
        // lock code under test, which replaces its inherited registry before touching its mutex.
        let pid = unsafe { fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            // SAFETY: these descriptors were returned by `pipe` in this child.
            unsafe {
                close(child_ready[0]);
                close(parent_released[1]);
            }
            drop(owner);
            let ready = [1u8];
            // SAFETY: the one-byte buffer is valid and the descriptor is the pipe write end.
            assert_eq!(unsafe { write(child_ready[1], ready.as_ptr().cast(), 1) }, 1);
            let mut release = [0u8; 1];
            // SAFETY: the one-byte buffer is valid and the descriptor is the pipe read end.
            assert_eq!(unsafe { read(parent_released[0], release.as_mut_ptr().cast(), 1) }, 1);
            let reopened = WriterLock::acquire(&path).is_ok();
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
        drop(owner);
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

    #[test]
    fn refusal_says_whether_this_process_or_a_held_lock_file_owns_the_path() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir()
            .join(format!("edge_writer_lock_unit_{}_{stamp}", std::process::id()));
        fs::create_dir(&dir).expect("create test directory");

        // Separate paths: neither case waits for the OS to release the other's lock.
        let mine = dir.join("mine.tedge");
        let owner = WriterLock::acquire(&mine).expect("first writer");
        let err = refusal(&mine);
        assert!(err.contains("is already open in this process"), "{err}");
        assert!(!err.contains("another process"), "{err}");

        // Holding the sidecar lock through another handle is what a second process does.
        let theirs = dir.join("theirs.tedge");
        let sidecar = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(dir.join("theirs.tedge.lock"))
            .expect("open sidecar");
        assert!(try_exclusive(&sidecar).expect("lock sidecar"));
        let err = refusal(&theirs);
        assert!(
            err.contains("is already open by another process (its lock file is held)"),
            "{err}"
        );
        assert!(!err.contains("in this process"), "{err}");

        drop(owner);
        drop(sidecar);
        let _ = fs::remove_dir_all(&dir);
    }
}
