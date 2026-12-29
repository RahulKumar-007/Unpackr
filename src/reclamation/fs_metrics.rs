use std::io::Result;
use std::path::{Path, PathBuf};

/// Live filesystem metadata for a mounted volume or Windows drive.
#[derive(Debug, Clone)]
pub struct VolumeInfo {
    pub root: PathBuf,
    pub display_name: String,
    pub label: String,
    pub fs_name: String,
    pub free_bytes: u64,
    pub total_bytes: u64,
}

impl VolumeInfo {
    pub fn used_fraction(&self) -> f32 {
        if self.total_bytes == 0 {
            0.0
        } else {
            let used = self.total_bytes.saturating_sub(self.free_bytes);
            (used as f64 / self.total_bytes as f64).clamp(0.0, 1.0) as f32
        }
    }
}

/// Queries volume metadata (free, total, label, filesystem name) for the volume containing `path`.
#[cfg(windows)]
pub fn get_volume_info(path: &Path) -> Option<VolumeInfo> {
    use std::path::Component;
    let mut root = PathBuf::new();
    for c in path.components() {
        match c {
            Component::Prefix(p) => root.push(p.as_os_str()),
            Component::RootDir => {
                root.push(c.as_os_str());
                break;
            }
            _ => break,
        }
    }
    if root.as_os_str().is_empty() {
        if let Ok(cwd) = std::env::current_dir() {
            for c in cwd.components() {
                match c {
                    Component::Prefix(p) => root.push(p.as_os_str()),
                    Component::RootDir => {
                        root.push(c.as_os_str());
                        break;
                    }
                    _ => break,
                }
            }
        }
    }
    if root.as_os_str().is_empty() {
        return None;
    }
    let (free_bytes, total_bytes) =
        crate::reclamation::win_fs::get_disk_space_totals(&root).ok()?;
    let (label, fs_name) = crate::reclamation::win_fs::get_volume_label_and_fs(&root);
    let root_str = root.to_string_lossy();
    let short = root_str.trim_end_matches('\\');
    let display_name = format!("Drive {}", short);
    Some(VolumeInfo {
        root,
        display_name,
        label,
        fs_name,
        free_bytes,
        total_bytes,
    })
}

#[cfg(unix)]
pub fn get_volume_info(path: &Path) -> Option<VolumeInfo> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let query_path = path
        .ancestors()
        .find(|a| !a.as_os_str().is_empty() && a.exists())
        .unwrap_or(Path::new("/"));
    let c_path = CString::new(query_path.as_os_str().as_bytes()).ok()?;
    let mut vfs: libc::statvfs = unsafe { std::mem::zeroed() };
    let ret = unsafe { libc::statvfs(c_path.as_ptr(), &mut vfs) };
    if ret != 0 {
        return None;
    }
    let block_size = if vfs.f_frsize > 0 {
        vfs.f_frsize as u64
    } else {
        vfs.f_bsize as u64
    };
    let free_bytes = (vfs.f_bavail as u64).saturating_mul(block_size);
    let total_bytes = (vfs.f_blocks as u64).saturating_mul(block_size);
    let root = query_path.to_path_buf();
    let display_name = if root == Path::new("/") {
        "Root /".to_string()
    } else {
        root.file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| root.display().to_string())
    };
    Some(VolumeInfo {
        root,
        display_name,
        label: String::new(),
        fs_name: String::new(),
        free_bytes,
        total_bytes,
    })
}

#[cfg(not(any(unix, windows)))]
pub fn get_volume_info(_path: &Path) -> Option<VolumeInfo> {
    None
}

/// Enumerates accessible local drives/volumes with real free and total space.
#[cfg(windows)]
pub fn list_volumes() -> Vec<VolumeInfo> {
    crate::reclamation::win_fs::list_logical_drive_roots()
        .into_iter()
        .filter_map(|r| get_volume_info(&r))
        .collect()
}

#[cfg(unix)]
pub fn list_volumes() -> Vec<VolumeInfo> {
    let mut roots: Vec<PathBuf> = vec![PathBuf::from("/")];
    if let Some(home) = crate::state::job::unpackr_home_dir() {
        if home.is_dir() && home != Path::new("/") {
            roots.push(home);
        }
    }
    if Path::new("/mnt").is_dir() {
        if let Ok(entries) = std::fs::read_dir("/mnt") {
            for e in entries.flatten().take(4) {
                if e.path().is_dir() {
                    roots.push(e.path());
                }
            }
        }
    }
    roots
        .into_iter()
        .filter_map(|r| get_volume_info(&r))
        .collect()
}

#[cfg(not(any(unix, windows)))]
pub fn list_volumes() -> Vec<VolumeInfo> {
    Vec::new()
}

/// Returns the user's Downloads directory if present on disk.
pub fn user_downloads_dir() -> Option<PathBuf> {
    let home = crate::state::job::unpackr_home_dir()?;
    let dl = home.join("Downloads");
    if dl.is_dir() {
        Some(dl)
    } else {
        Some(home)
    }
}

/// Returns the current process resident set size (working set) in bytes.
#[cfg(windows)]
pub fn get_process_rss_bytes() -> Option<u64> {
    crate::reclamation::win_fs::get_process_rss_bytes()
}

#[cfg(target_os = "linux")]
pub fn get_process_rss_bytes() -> Option<u64> {
    let statm = std::fs::read_to_string("/proc/self/statm").ok()?;
    let rss_pages: u64 = statm.split_whitespace().nth(1)?.parse().ok()?;
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64;
    if page_size > 0 {
        Some(rss_pages.saturating_mul(page_size))
    } else {
        Some(rss_pages.saturating_mul(4096))
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn get_process_rss_bytes() -> Option<u64> {
    None
}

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
/// On Unix, queries `statvfs` (`f_frsize`, falling back to `f_bsize`) and clamps
/// to at least `DEFAULT_BLOCK_SIZE` (4,096 bytes).
#[cfg(windows)]
pub fn get_sparse_granularity(path: &Path) -> u64 {
    crate::reclamation::win_fs::get_sparse_granularity(path)
}

#[cfg(unix)]
pub fn get_sparse_granularity(path: &Path) -> u64 {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let default_bs = crate::reclamation::puncher::DEFAULT_BLOCK_SIZE;
    let query_path = path
        .ancestors()
        .find(|a| !a.as_os_str().is_empty() && a.exists())
        .unwrap_or(Path::new("/"));
    let Ok(c_path) = CString::new(query_path.as_os_str().as_bytes()) else {
        return default_bs;
    };

    let mut vfs: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c_path.as_ptr(), &mut vfs) } != 0 {
        return default_bs;
    }

    // Prefer f_frsize (fundamental allocation block size); on macOS APFS,
    // f_bsize is often the 1 MiB preferred I/O size while f_frsize is 4096 B.
    let block_size = if vfs.f_frsize > 0 {
        vfs.f_frsize as u64
    } else {
        vfs.f_bsize as u64
    };
    block_size.max(default_bs)
}

#[cfg(not(any(unix, windows)))]
pub fn get_sparse_granularity(_path: &Path) -> u64 {
    crate::reclamation::puncher::DEFAULT_BLOCK_SIZE
}

/// Returns whether the volume containing `path` supports sparse files,
/// or `None` if support cannot be determined on this platform.
#[cfg(windows)]
pub fn supports_sparse_files(path: &Path) -> Option<bool> {
    crate::reclamation::win_fs::supports_sparse_files(path)
}

#[cfg(target_os = "macos")]
fn macos_supports_sparse_via_statfs(path: &Path) -> Option<bool> {
    use std::ffi::{CStr, CString};
    use std::os::unix::ffi::OsStrExt;

    let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut sfs: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(c_path.as_ptr(), &mut sfs) } != 0 {
        return None;
    }
    let fstype = unsafe { CStr::from_ptr(sfs.f_fstypename.as_ptr()) }
        .to_string_lossy()
        .to_ascii_lowercase();
    match fstype.as_str() {
        "apfs" => Some(true),
        "hfs" | "msdos" | "exfat" | "ntfs" | "cd9660" | "udf" => Some(false),
        _ => None,
    }
}

#[cfg(target_os = "macos")]
pub fn supports_sparse_files(path: &Path) -> Option<bool> {
    use std::io::Write;
    use std::os::unix::io::AsRawFd;

    let query_dir = path
        .ancestors()
        .find(|a| !a.as_os_str().is_empty() && a.is_dir())
        .unwrap_or(Path::new("/"));

    let gran = get_sparse_granularity(query_dir);
    // Avoid allocating a huge probe buffer on exotic filesystems; fall back to statfs.
    if gran > 1024 * 1024 {
        return macos_supports_sparse_via_statfs(query_dir);
    }

    let Ok(mut probe) = tempfile::tempfile_in(query_dir) else {
        return macos_supports_sparse_via_statfs(query_dir);
    };

    let buf = vec![0xA5u8; gran as usize];
    if probe.write_all(&buf).is_err() {
        return macos_supports_sparse_via_statfs(query_dir);
    }

    let Ok(fp_length) = libc::off_t::try_from(gran) else {
        return macos_supports_sparse_via_statfs(query_dir);
    };
    let punch = libc::fpunchhole_t {
        fp_flags: 0,
        reserved: 0,
        fp_offset: 0,
        fp_length,
    };
    let ret = unsafe { libc::fcntl(probe.as_raw_fd(), libc::F_PUNCHHOLE, &punch as *const _) };
    if ret == 0 {
        return Some(true);
    }
    match std::io::Error::last_os_error().raw_os_error() {
        Some(libc::ENOTSUP) | Some(libc::EOPNOTSUPP) | Some(libc::EINVAL) => Some(false),
        _ => macos_supports_sparse_via_statfs(query_dir),
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn supports_sparse_files(_path: &Path) -> Option<bool> {
    None
}

/// RAII guard preventing idle system sleep during long extractions on Windows.
#[cfg(windows)]
pub use crate::reclamation::win_fs::SleepGuard;

/// RAII guard preventing idle system sleep during long extractions on macOS
/// via `caffeinate -i -w <pid>`. Best-effort: gracefully no-ops if unavailable.
#[cfg(target_os = "macos")]
pub struct SleepGuard {
    active: bool,
    child: Option<std::process::Child>,
}

#[cfg(target_os = "macos")]
impl SleepGuard {
    pub fn acquire(prevent_sleep: bool) -> Self {
        if !prevent_sleep {
            return Self {
                active: false,
                child: None,
            };
        }
        let pid = std::process::id().to_string();
        match std::process::Command::new("caffeinate")
            .args(["-i", "-w", &pid])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
        {
            Ok(mut child) => {
                if let Ok(Some(_)) = child.try_wait() {
                    Self {
                        active: false,
                        child: None,
                    }
                } else {
                    Self {
                        active: true,
                        child: Some(child),
                    }
                }
            }
            Err(_) => Self {
                active: false,
                child: None,
            },
        }
    }

    pub fn is_active(&self) -> bool {
        self.active
    }

    #[cfg(test)]
    fn child_pid(&self) -> Option<u32> {
        self.child.as_ref().map(|c| c.id())
    }
}

#[cfg(target_os = "macos")]
impl Drop for SleepGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        self.active = false;
    }
}

/// RAII guard preventing idle system sleep during long extractions on Linux
/// via `systemd-inhibit` wrapping `cat` on a piped stdin.
///
/// Closing stdin on drop (or automatically by the kernel even on `SIGKILL`)
/// gives `cat` EOF so both `cat` and `systemd-inhibit` exit cleanly without
/// leaking orphan processes. Best-effort: gracefully no-ops if unavailable or
/// when running without systemd/logind (e.g., containers or headless CI).
#[cfg(target_os = "linux")]
pub struct SleepGuard {
    active: bool,
    child: Option<std::process::Child>,
}

#[cfg(target_os = "linux")]
impl SleepGuard {
    pub fn acquire(prevent_sleep: bool) -> Self {
        if !prevent_sleep {
            return Self {
                active: false,
                child: None,
            };
        }
        match std::process::Command::new("systemd-inhibit")
            .args([
                "--what=idle:sleep",
                "--mode=block",
                "--who=Unpackr",
                "--why=Archive extraction in progress",
                "cat",
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
        {
            Ok(mut child) => {
                if let Ok(Some(_)) = child.try_wait() {
                    Self {
                        active: false,
                        child: None,
                    }
                } else {
                    Self {
                        active: true,
                        child: Some(child),
                    }
                }
            }
            Err(_) => Self {
                active: false,
                child: None,
            },
        }
    }

    pub fn is_active(&self) -> bool {
        self.active
    }

    #[cfg(test)]
    fn child_pid(&self) -> Option<u32> {
        self.child.as_ref().map(|c| c.id())
    }
}

#[cfg(target_os = "linux")]
impl Drop for SleepGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            // Close stdin first so `cat` receives EOF and systemd-inhibit releases cleanly.
            drop(child.stdin.take());
            let deadline = std::time::Instant::now() + std::time::Duration::from_millis(500);
            loop {
                match child.try_wait() {
                    Ok(Some(_)) | Err(_) => break,
                    Ok(None) if std::time::Instant::now() >= deadline => {
                        let _ = child.kill();
                        let _ = child.wait();
                        break;
                    }
                    Ok(None) => std::thread::sleep(std::time::Duration::from_millis(5)),
                }
            }
        }
        self.active = false;
    }
}

/// No-op RAII guard on other platforms without sleep-inhibition support.
#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
pub struct SleepGuard {
    active: bool,
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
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
pub fn check_reclaim_writable(
    path: &Path,
) -> std::result::Result<(), crate::reclamation::ReclamationError> {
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
        #[cfg(not(any(windows, target_os = "macos")))]
        {
            assert_eq!(supports_sparse_files(dir.path()), None);
        }
        #[cfg(target_os = "macos")]
        {
            // Result depends on mount filesystem (Some(true) on APFS, Some(false) on HFS+/FAT32/exFAT).
            let _ = supports_sparse_files(dir.path());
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

    #[test]
    fn test_get_sparse_granularity_minimum() {
        let dir = tempdir().unwrap();
        let gran = get_sparse_granularity(dir.path());
        assert!(
            gran >= crate::reclamation::puncher::DEFAULT_BLOCK_SIZE,
            "granularity {} must be >= 4096",
            gran
        );
    }

    #[test]
    fn test_sleep_guard_acquire_drop_no_leak() {
        let inactive = SleepGuard::acquire(false);
        assert!(!inactive.is_active());
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        assert_eq!(inactive.child_pid(), None);
        drop(inactive);

        let active = SleepGuard::acquire(true);
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let spawned_pid = active.child_pid();
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if !active.is_active() {
            assert_eq!(spawned_pid, None);
        }
        drop(active);

        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if let Some(pid) = spawned_pid {
            // Confirm child exited cleanly and was reaped (no live process or zombie left).
            let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
            assert_eq!(
                rc, -1,
                "SleepGuard child pid {} is still alive after drop",
                pid
            );
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::ESRCH),
                "expected ESRCH for reaped SleepGuard child pid {}",
                pid
            );
        }
    }
}
