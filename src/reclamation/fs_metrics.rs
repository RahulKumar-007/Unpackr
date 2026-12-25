use std::io::Result;
use std::path::Path;

/// Returns the actual physical disk space allocated to a file in bytes,
/// querying filesystem allocation blocks (`st_blocks * 512`) to accurately
/// reflect sparse holes.
#[cfg(unix)]
pub fn get_physical_allocated_bytes(path: &Path) -> Result<u64> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;

    let mut stat_buf: libc::stat = unsafe { std::mem::zeroed() };
    let ret = unsafe { libc::stat(c_path.as_ptr(), &mut stat_buf) };

    if ret != 0 {
        return Err(std::io::Error::last_os_error());
    }

    // On Linux/POSIX systems, st_blocks is explicitly defined in units of 512-byte blocks.
    Ok((stat_buf.st_blocks as u64) * 512)
}

#[cfg(windows)]
pub fn get_physical_allocated_bytes(path: &Path) -> Result<u64> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{GetLastError, SetLastError, NO_ERROR};
    use windows_sys::Win32::Storage::FileSystem::{GetCompressedFileSizeW, INVALID_FILE_SIZE};

    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut high: u32 = 0;
    unsafe { SetLastError(NO_ERROR) };
    let low = unsafe { GetCompressedFileSizeW(wide.as_ptr(), &mut high) };
    if low == INVALID_FILE_SIZE {
        let err = unsafe { GetLastError() };
        if err != NO_ERROR {
            return Err(std::io::Error::from_raw_os_error(err as i32));
        }
    }
    Ok(((high as u64) << 32) | (low as u64))
}

#[cfg(not(any(unix, windows)))]
pub fn get_physical_allocated_bytes(path: &Path) -> Result<u64> {
    let metadata = std::fs::metadata(path)?;
    Ok(metadata.len())
}

/// Returns free disk bytes available to the calling user on the volume containing `path`.
#[cfg(unix)]
pub fn get_free_disk_bytes(path: &Path) -> Result<u64> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let query_path = path
        .ancestors()
        .find(|a| !a.as_os_str().is_empty() && a.exists())
        .unwrap_or(Path::new("."));

    let c_path = CString::new(query_path.as_os_str().as_bytes())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;

    let mut vfs: libc::statvfs = unsafe { std::mem::zeroed() };
    let ret = unsafe { libc::statvfs(c_path.as_ptr(), &mut vfs) };
    if ret != 0 {
        return Err(std::io::Error::last_os_error());
    }

    let block_size = if vfs.f_frsize > 0 {
        vfs.f_frsize as u64
    } else {
        vfs.f_bsize as u64
    };
    Ok((vfs.f_bavail as u64).saturating_mul(block_size))
}

#[cfg(windows)]
pub fn get_free_disk_bytes(path: &Path) -> Result<u64> {
    crate::reclamation::win_fs::get_free_disk_bytes(path)
}

#[cfg(not(any(unix, windows)))]
pub fn get_free_disk_bytes(_path: &Path) -> Result<u64> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "free disk space query not supported on this platform",
    ))
}

/// Returns the effective sparse hole-punching allocation granularity in bytes
/// for the volume containing `path`.
///
/// On Windows NTFS, this returns at least 65,536 bytes (64 KiB) because
/// `FSCTL_SET_ZERO_DATA` only deallocates complete 64 KiB-aligned sparse chunks.
/// On Unix, returns `DEFAULT_BLOCK_SIZE` (4,096 bytes).
#[cfg(windows)]
pub fn get_sparse_granularity(path: &Path) -> u64 {
    crate::reclamation::win_fs::get_sparse_granularity(path)
}

#[cfg(not(windows))]
pub fn get_sparse_granularity(_path: &Path) -> u64 {
    crate::reclamation::puncher::DEFAULT_BLOCK_SIZE
}

/// Returns whether the volume containing `path` supports sparse files,
/// or `None` if support cannot be determined on this platform.
#[cfg(windows)]
pub fn supports_sparse_files(path: &Path) -> Option<bool> {
    crate::reclamation::win_fs::supports_sparse_files(path)
}

#[cfg(not(windows))]
pub fn supports_sparse_files(_path: &Path) -> Option<bool> {
    None
}

/// RAII guard preventing idle system sleep during long extractions on Windows.
/// No-op on non-Windows platforms.
#[cfg(windows)]
pub use crate::reclamation::win_fs::SleepGuard;

#[cfg(not(windows))]
pub struct SleepGuard {
    active: bool,
}

#[cfg(not(windows))]
impl SleepGuard {
    pub fn acquire(prevent_sleep: bool) -> Self {
        let _ = prevent_sleep;
        Self { active: false }
    }

    pub fn is_active(&self) -> bool {
        self.active
    }
}

/// Opens a file read-only with sequential-read hinting (`FILE_FLAG_SEQUENTIAL_SCAN` on Windows).
#[cfg(windows)]
pub fn open_sequential_read(path: &Path) -> Result<std::fs::File> {
    crate::reclamation::win_fs::open_sequential_read(path)
}

#[cfg(not(windows))]
pub fn open_sequential_read(path: &Path) -> Result<std::fs::File> {
    std::fs::File::open(path)
}

/// Checks upfront (with no side effects) whether an archive file can be opened
/// read/write for in-place reclamation (catches read-only attributes, missing
/// write permissions, non-file paths, and exclusive locks / sharing violations).
pub fn check_reclaim_writable(path: &Path) -> std::result::Result<(), crate::reclamation::ReclamationError> {
    use crate::reclamation::ReclamationError;
    use std::fs::{self, OpenOptions};
    use std::io::{Error, ErrorKind};

    let meta = fs::metadata(path).map_err(ReclamationError::Io)?;
    if !meta.is_file() {
        return Err(ReclamationError::Io(Error::new(
            ErrorKind::InvalidInput,
            format!("archive path is not a regular file: {}", path.display()),
        )));
    }
    if meta.permissions().readonly() {
        return Err(ReclamationError::Io(Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "archive is read-only and cannot be reclaimed in-place: {}",
                path.display()
            ),
        )));
    }

    // Probe read/write access without creating, truncating, writing, or modifying sparse flags.
    let _probe = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(ReclamationError::Io)?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn test_supports_sparse_files_and_check_reclaim_writable() {
        let dir = tempdir().unwrap();
        #[cfg(windows)]
        {
            assert_eq!(supports_sparse_files(dir.path()), Some(true));
            let missing_child = dir.path().join("nonexistent_subdir").join("file.zip");
            assert_eq!(supports_sparse_files(&missing_child), Some(true));
        }
        #[cfg(not(windows))]
        {
            assert_eq!(supports_sparse_files(dir.path()), None);
        }

        // Directory is rejected
        assert!(check_reclaim_writable(dir.path()).is_err());

        // Missing file is rejected
        assert!(check_reclaim_writable(&dir.path().join("missing.zip")).is_err());

        // Writable file succeeds with zero content/mtime/sparse side effects
        let path = dir.path().join("probe.zip");
        let data = b"unpackr-readonly-probe";
        fs::write(&path, data).unwrap();
        let mtime_before = fs::metadata(&path).unwrap().modified().unwrap();

        check_reclaim_writable(&path).expect("writable file must pass probe");

        assert_eq!(fs::read(&path).unwrap(), data);
        assert_eq!(
            fs::metadata(&path).unwrap().modified().unwrap(),
            mtime_before
        );

        // Read-only file is rejected cleanly
        let mut perms = fs::metadata(&path).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&path, perms).unwrap();

        let err = check_reclaim_writable(&path).unwrap_err();
        match err {
            crate::reclamation::ReclamationError::Io(io_err) => {
                assert_eq!(io_err.kind(), std::io::ErrorKind::PermissionDenied);
            }
            other => panic!("expected PermissionDenied Io error, got {other:?}"),
        }

        // Restore writable permission for cleanup
        let mut perms = fs::metadata(&path).unwrap().permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        fs::set_permissions(&path, perms).unwrap();

        // Exclusive lock (Windows share_mode(0)) is caught upfront
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            let _lock = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .share_mode(0)
                .open(&path)
                .unwrap();
            assert!(check_reclaim_writable(&path).is_err());
        }
    }
}
