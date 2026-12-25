use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Component, Path, PathBuf};

use windows_sys::Win32::Foundation::{
    GetLastError, ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED, NO_ERROR,
};
use windows_sys::Win32::Storage::FileSystem::{
    GetDiskFreeSpaceExW, GetDiskFreeSpaceW, GetLogicalDrives, GetVolumeInformationW,
};
use windows_sys::Win32::System::Ioctl::{
    FILE_ZERO_DATA_INFORMATION, FSCTL_SET_SPARSE, FSCTL_SET_ZERO_DATA,
};
use windows_sys::Win32::System::Power::{
    SetThreadExecutionState, ES_CONTINUOUS, ES_SYSTEM_REQUIRED,
};
use windows_sys::Win32::System::IO::DeviceIoControl;

/// NTFS sparse file deallocation unit size (16 × 4 KiB clusters = 64 KiB).
///
/// Empirically, `FSCTL_SET_ZERO_DATA` on NTFS only deallocates physical disk
/// clusters for complete 64 KiB-aligned ranges covered by a single call;
/// sub-64 KiB calls (even sequential ones covering a full 64 KiB chunk) only
/// zero-fill in place without releasing disk space.
pub const NTFS_SPARSE_GRANULARITY: u64 = 65_536;

/// Win32 volume flag indicating sparse file support.
const FILE_SUPPORTS_SPARSE_FILES_FLAG: u32 = 0x0000_0040;

/// Win32 file flag hinting sequential read caching (`FILE_FLAG_SEQUENTIAL_SCAN`).
const FILE_FLAG_SEQUENTIAL_SCAN_FLAG: u32 = 0x0800_0000;

fn to_wide_null(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain(Some(0)).collect()
}

fn volume_root(path: &Path) -> Option<PathBuf> {
    let mut root = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => root.push(p.as_os_str()),
            Component::RootDir => {
                root.push(comp.as_os_str());
                break;
            }
            _ => break,
        }
    }
    if root.as_os_str().is_empty() {
        None
    } else {
        Some(root)
    }
}

fn existing_directory_for_query(path: &Path) -> PathBuf {
    for ancestor in path.ancestors() {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        if ancestor.is_dir() {
            return ancestor.to_path_buf();
        }
    }
    volume_root(path).unwrap_or_else(|| PathBuf::from("."))
}

/// Marks a file as sparse on NTFS/ReFS so seeking past EOF or calling
/// `punch_zero_data` deallocates physical clusters instead of zero-filling.
pub fn set_sparse(file: &File) -> io::Result<()> {
    let mut bytes_returned: u32 = 0;
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            FSCTL_SET_SPARSE,
            std::ptr::null(),
            0,
            std::ptr::null_mut(),
            0,
            &mut bytes_returned,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Returns true if an I/O error indicates the filesystem does not support sparse
/// file control codes (e.g., FAT32 or exFAT).
pub fn is_unsupported_sparse_error(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error().map(|c| c as u32),
        Some(ERROR_INVALID_FUNCTION) | Some(ERROR_NOT_SUPPORTED)
    )
}

/// Punches a sparse zero-data range `[offset, offset + length)` on a sparse file.
///
/// NTFS/ReFS zeros unaligned edges and deallocates full sparse allocation chunks
/// (64 KiB on standard NTFS volumes) strictly within the requested interval.
/// Returns `InvalidInput` if either bound overflows `i64`.
pub fn punch_zero_data(file: &File, offset: u64, length: u64) -> io::Result<()> {
    if length == 0 {
        return Ok(());
    }

    let end = offset.checked_add(length).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "hole punch range overflows u64",
        )
    })?;

    let file_offset = i64::try_from(offset).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "hole punch offset exceeds i64::MAX",
        )
    })?;
    let beyond_final_zero = i64::try_from(end).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "hole punch end offset exceeds i64::MAX",
        )
    })?;

    let info = FILE_ZERO_DATA_INFORMATION {
        FileOffset: file_offset,
        BeyondFinalZero: beyond_final_zero,
    };

    let mut bytes_returned: u32 = 0;
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            FSCTL_SET_ZERO_DATA,
            &info as *const _ as *const _,
            std::mem::size_of::<FILE_ZERO_DATA_INFORMATION>() as u32,
            std::ptr::null_mut(),
            0,
            &mut bytes_returned,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        let code = unsafe { GetLastError() };
        if code != NO_ERROR {
            return Err(io::Error::from_raw_os_error(code as i32));
        }
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Queries free disk bytes available to the calling user on the volume containing `path`
/// via `GetDiskFreeSpaceExW` (quota-aware, full 64-bit).
///
/// Walks up ancestors if `path` is a file or does not exist yet.
pub fn get_free_disk_bytes(path: &Path) -> io::Result<u64> {
    let query_dir = existing_directory_for_query(path);
    let wide = to_wide_null(&query_dir);

    let mut free_available: u64 = 0;
    let mut total_bytes: u64 = 0;
    let mut total_free: u64 = 0;

    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut free_available,
            &mut total_bytes,
            &mut total_free,
        )
    };
    if ok == 0 {
        let code = unsafe { GetLastError() };
        if code != NO_ERROR {
            return Err(io::Error::from_raw_os_error(code as i32));
        }
        return Err(io::Error::last_os_error());
    }

    Ok(free_available)
}

/// Queries whether the volume containing `path` reports `FILE_SUPPORTS_SPARSE_FILES`.
pub fn supports_sparse_files(path: &Path) -> Option<bool> {
    let root = volume_root(path).or_else(|| {
        std::env::current_dir()
            .ok()
            .and_then(|cwd| volume_root(&cwd))
    })?;
    let wide = to_wide_null(&root);

    let mut flags: u32 = 0;
    let ok = unsafe {
        GetVolumeInformationW(
            wide.as_ptr(),
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut flags,
            std::ptr::null_mut(),
            0,
        )
    };
    if ok == 0 {
        return None;
    }

    Some((flags & FILE_SUPPORTS_SPARSE_FILES_FLAG) != 0)
}

/// Queries the volume cluster size in bytes for the given root path, if available.
pub fn get_cluster_size(path: &Path) -> Option<u64> {
    let root = volume_root(path).or_else(|| {
        std::env::current_dir()
            .ok()
            .and_then(|cwd| volume_root(&cwd))
    })?;

    let wide = to_wide_null(&root);
    let mut sectors_per_cluster: u32 = 0;
    let mut bytes_per_sector: u32 = 0;
    let mut free_clusters: u32 = 0;
    let mut total_clusters: u32 = 0;

    let ok = unsafe {
        GetDiskFreeSpaceW(
            wide.as_ptr(),
            &mut sectors_per_cluster,
            &mut bytes_per_sector,
            &mut free_clusters,
            &mut total_clusters,
        )
    };
    if ok == 0 {
        return None;
    }

    let size = (sectors_per_cluster as u64).checked_mul(bytes_per_sector as u64)?;
    if size == 0 {
        None
    } else {
        Some(size)
    }
}

/// Returns the effective sparse hole-punching allocation granularity in bytes
/// for the volume containing `path`.
///
/// On NTFS volumes with clusters <= 4 KiB, sparse chunks are 64 KiB (16 clusters).
/// On volumes with larger clusters, returns the cluster size itself.
pub fn get_sparse_granularity(path: &Path) -> u64 {
    get_cluster_size(path)
        .unwrap_or(4096)
        .max(NTFS_SPARSE_GRANULARITY)
}

/// RAII guard preventing Windows from entering idle sleep while long extractions run.
///
/// Calls `SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED)` when acquired
/// with `prevent_sleep = true`, and resets to `ES_CONTINUOUS` on drop. Best-effort:
/// never panics or fails extraction if the OS returns 0.
pub struct SleepGuard {
    active: bool,
}

impl SleepGuard {
    pub fn acquire(prevent_sleep: bool) -> Self {
        if !prevent_sleep {
            return Self { active: false };
        }
        let prev = unsafe { SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED) };
        Self { active: prev != 0 }
    }

    pub fn is_active(&self) -> bool {
        self.active
    }
}

impl Drop for SleepGuard {
    fn drop(&mut self) {
        if self.active {
            unsafe {
                SetThreadExecutionState(ES_CONTINUOUS);
            }
            self.active = false;
        }
    }
}

/// Queries free and total disk bytes on the volume containing `path` via `GetDiskFreeSpaceExW`.
pub fn get_disk_space_totals(path: &Path) -> io::Result<(u64, u64)> {
    let query_dir = existing_directory_for_query(path);
    let wide = to_wide_null(&query_dir);

    let mut free_available: u64 = 0;
    let mut total_bytes: u64 = 0;
    let mut total_free: u64 = 0;

    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut free_available,
            &mut total_bytes,
            &mut total_free,
        )
    };
    if ok == 0 {
        let code = unsafe { GetLastError() };
        if code != NO_ERROR {
            return Err(io::Error::from_raw_os_error(code as i32));
        }
        return Err(io::Error::last_os_error());
    }

    Ok((free_available, total_bytes))
}

/// Returns `(volume_label, filesystem_name)` for the volume containing `path`.
pub fn get_volume_label_and_fs(path: &Path) -> (String, String) {
    let root = match volume_root(path).or_else(|| {
        std::env::current_dir()
            .ok()
            .and_then(|cwd| volume_root(&cwd))
    }) {
        Some(r) => r,
        None => return (String::new(), String::new()),
    };
    let wide = to_wide_null(&root);
    let mut label_buf = [0u16; 256];
    let mut fs_buf = [0u16; 64];
    let mut flags: u32 = 0;
    let ok = unsafe {
        GetVolumeInformationW(
            wide.as_ptr(),
            label_buf.as_mut_ptr(),
            label_buf.len() as u32,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut flags,
            fs_buf.as_mut_ptr(),
            fs_buf.len() as u32,
        )
    };
    if ok == 0 {
        return (String::new(), String::new());
    }
    let from_wide = |buf: &[u16]| -> String {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..len]).trim().to_string()
    };
    (from_wide(&label_buf), from_wide(&fs_buf))
}

/// Returns existing logical drive roots on Windows (e.g. `C:\`, `D:\`).
pub fn list_logical_drive_roots() -> Vec<PathBuf> {
    let mask = unsafe { GetLogicalDrives() };
    let mut roots = Vec::new();
    for i in 0..26u32 {
        if (mask & (1u32 << i)) != 0 {
            let letter = (b'A' + i as u8) as char;
            roots.push(PathBuf::from(format!("{}:\\", letter)));
        }
    }
    roots
}

/// Queries the current process working set (RSS) in bytes on Windows.
pub fn get_process_rss_bytes() -> Option<u64> {
    use windows_sys::Win32::System::ProcessStatus::{
        K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    let mut counters: PROCESS_MEMORY_COUNTERS = unsafe { std::mem::zeroed() };
    counters.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
    let ok = unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut counters, counters.cb) };
    if ok != 0 {
        Some(counters.WorkingSetSize as u64)
    } else {
        None
    }
}

/// Opens a file read-only with `FILE_FLAG_SEQUENTIAL_SCAN` to hint aggressive
/// sequential read-ahead on Windows (preserving default shared access flags).
pub fn open_sequential_read(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_SEQUENTIAL_SCAN_FLAG)
        .open(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Seek, SeekFrom, Write};
    use tempfile::NamedTempFile;

    #[test]
    fn test_punch_zero_data_rejects_i64_overflow() {
        let tmp = NamedTempFile::new().unwrap();
        let file = tmp.reopen().unwrap();
        let err = punch_zero_data(&file, (i64::MAX as u64) + 1, 4096).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        let err2 = punch_zero_data(&file, i64::MAX as u64, 1).unwrap_err();
        assert_eq!(err2.kind(), io::ErrorKind::InvalidInput);

        let err3 = punch_zero_data(&file, u64::MAX, 1).unwrap_err();
        assert_eq!(err3.kind(), io::ErrorKind::InvalidInput);

        // Zero-length range is a safe no-op
        punch_zero_data(&file, 0, 0).unwrap();
    }

    #[test]
    fn test_windows_free_space_and_sparse_granularity() {
        let tmp_dir = tempfile::tempdir().unwrap();
        let free = get_free_disk_bytes(tmp_dir.path()).expect("GetDiskFreeSpaceExW failed");
        assert!(free > 0);

        // Also works for a non-existent child path
        let missing = tmp_dir.path().join("does").join("not").join("exist.bin");
        let free_missing =
            get_free_disk_bytes(&missing).expect("ancestor fallback failed for missing path");
        assert!(free_missing > 0);

        let gran = get_sparse_granularity(tmp_dir.path());
        assert!(gran >= NTFS_SPARSE_GRANULARITY);
        assert!(gran.is_power_of_two());

        // C:\ NTFS supports sparse files
        if let Some(supported) = supports_sparse_files(tmp_dir.path()) {
            assert!(supported);
        }
    }

    #[test]
    fn test_ntfs_64k_punch_frees_physical_bytes_and_preserves_edges() {
        use crate::reclamation::fs_metrics::get_physical_allocated_bytes;

        let mut tmp = NamedTempFile::new().unwrap();
        let total_size = 512 * 1024usize;
        let pattern: Vec<u8> = (0..total_size).map(|i| ((i % 251) as u8) | 1).collect();
        tmp.write_all(&pattern).unwrap();
        tmp.flush().unwrap();

        let path = tmp.path().to_path_buf();
        if supports_sparse_files(&path) != Some(true) {
            return;
        }

        let before = get_physical_allocated_bytes(&path).unwrap();
        assert!(before >= total_size as u64);

        let file = tmp.reopen().unwrap();
        set_sparse(&file).unwrap();
        // Punch 4 × 64 KiB aligned chunks in the middle: [64K, 320K)
        punch_zero_data(&file, 65_536, 262_144).unwrap();
        drop(file);

        let after = get_physical_allocated_bytes(&path).unwrap();
        assert_eq!(
            before.saturating_sub(after),
            262_144,
            "expected exact 256 KiB freed on NTFS (before={}, after={})",
            before,
            after
        );

        // Verify bytes before and after the hole are completely untouched
        let mut reader = tmp.reopen().unwrap();
        let mut buf = vec![0u8; total_size];
        reader.seek(SeekFrom::Start(0)).unwrap();
        reader.read_exact(&mut buf).unwrap();
        assert_eq!(&buf[..65_536], &pattern[..65_536]);
        assert!(buf[65_536..327_680].iter().all(|&b| b == 0));
        assert_eq!(&buf[327_680..], &pattern[327_680..]);
    }

    #[test]
    fn test_sleep_guard_and_open_sequential_read() {
        let inactive = SleepGuard::acquire(false);
        assert!(!inactive.is_active());
        drop(inactive);

        let active = SleepGuard::acquire(true);
        // Best-effort OS call: must never panic regardless of return value; drop resets cleanly.
        let _ = active.is_active();
        drop(active);

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("seq_read.bin");
        let payload: Vec<u8> = (0..131_072usize)
            .map(|i| (i.wrapping_mul(29) % 256) as u8)
            .collect();
        std::fs::write(&path, &payload).unwrap();

        let mut reader = open_sequential_read(&path).expect("open_sequential_read failed");
        let mut read_back = Vec::new();
        reader.read_to_end(&mut read_back).unwrap();
        assert_eq!(read_back, payload);
    }
}
