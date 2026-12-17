//! File identity for tests that detect a file being replaced by a rename: the inode number on
//! Unix and the NTFS file index on Windows. Both change when a new file is renamed onto the
//! path and stay the same while the same file is kept.

use std::io;
use std::path::Path;

#[cfg(unix)]
pub fn file_id(path: &Path) -> io::Result<u64> {
    use std::os::unix::fs::MetadataExt;
    Ok(std::fs::metadata(path)?.ino())
}

/// `std::os::windows::fs::MetadataExt::file_index` is unstable, so this reads the index with
/// `GetFileInformationByHandle`.
#[cfg(windows)]
pub fn file_id(path: &Path) -> io::Result<u64> {
    use std::os::windows::io::AsRawHandle;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetFileInformationByHandle(file: *mut std::ffi::c_void, info: *mut u32) -> i32;
    }

    let file = std::fs::File::open(path)?;
    // `BY_HANDLE_FILE_INFORMATION` is 13 DWORDs; `nFileIndexHigh` and `nFileIndexLow` are the
    // last two.
    let mut info = [0u32; 13];
    // SAFETY: `file` keeps the handle open for the call, and `info` is a writable, 4-byte
    // aligned buffer of the size of `BY_HANDLE_FILE_INFORMATION`.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), info.as_mut_ptr()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((u64::from(info[11]) << 32) | u64::from(info[12]))
}
