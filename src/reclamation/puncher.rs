use crate::archive::{ArchiveEntryMetadata, ZipEntryMetadata};
use crate::reclamation::error::ReclamationError;
use serde::{Deserialize, Serialize};
use std::fs::File;

pub const DEFAULT_BLOCK_SIZE: u64 = 4096;

/// Strategy used for in-place archive storage reclamation during extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReclaimMode {
    /// Prefer hole punching when the filesystem supports sparse files; fall back
    /// to tail truncation (when supported for the archive format) otherwise.
    #[default]
    Auto,
    /// Reclaim extracted entry ranges in place via OS hole punching
    /// (`fallocate`, `F_PUNCHHOLE`, or `FSCTL_SET_ZERO_DATA`).
    HolePunch,
    /// Reclaim extracted entries from the end of the archive backward via
    /// crash-safe file truncation (`set_len` + `sync_all`).
    TailTruncate,
}

impl ReclaimMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::HolePunch => "hole-punch",
            Self::TailTruncate => "tail-truncate",
        }
    }
}

impl std::fmt::Display for ReclaimMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Inserts `[start, end)` into a sorted, disjoint, coalesced list of byte intervals.
pub fn merge_byte_range(ranges: &mut Vec<(u64, u64)>, start: u64, end: u64) {
    if end <= start {
        return;
    }
    let mut new_start = start;
    let mut new_end = end;
    let mut out = Vec::with_capacity(ranges.len() + 1);
    let mut inserted = false;
    for &(s, e) in ranges.iter() {
        if e < new_start {
            out.push((s, e));
        } else if s > new_end {
            if !inserted {
                out.push((new_start, new_end));
                inserted = true;
            }
            out.push((s, e));
        } else {
            new_start = new_start.min(s);
            new_end = new_end.max(e);
        }
    }
    if !inserted {
        out.push((new_start, new_end));
    }
    *ranges = out;
}

/// Calculates the safe, inward-aligned block range for hole punching.
///
/// Given an entry's compressed data interval [D_start, D_end), the range is rounded:
/// R_start = ceil(D_start / block_size) * block_size
/// R_end   = floor(D_end / block_size) * block_size
///
/// If R_end > R_start, returns Some((R_start, R_end - R_start)).
/// Otherwise returns None (no whole blocks to punch).
pub fn compute_inward_reclaim_range(
    data_offset: u64,
    compressed_size: u64,
    block_size: u64,
) -> Option<(u64, u64)> {
    if compressed_size == 0 || block_size == 0 {
        return None;
    }

    let d_start = data_offset;
    let d_end = data_offset.checked_add(compressed_size)?;

    // Inward ceiling: (d_start + block_size - 1) / block_size * block_size
    let r_start = {
        let val = d_start.checked_add(block_size - 1)?;
        (val / block_size) * block_size
    };

    // Inward floor: (d_end / block_size) * block_size
    let r_end = (d_end / block_size) * block_size;

    if r_end > r_start {
        Some((r_start, r_end - r_start))
    } else {
        None
    }
}

pub struct ArchiveHolePuncher {
    file: File,
    archive_size: u64,
    central_directory_offset: u64,
    block_size: u64,
    total_reclaimed_bytes: u64,
    reclaimed_ranges: Vec<(u64, u64)>,
    #[cfg(windows)]
    sparse_initialized: bool,
}

impl ArchiveHolePuncher {
    pub fn new(file: File, archive_size: u64, central_directory_offset: u64) -> Self {
        Self::with_block_size(
            file,
            archive_size,
            central_directory_offset,
            DEFAULT_BLOCK_SIZE,
        )
    }

    pub fn with_block_size(
        file: File,
        archive_size: u64,
        central_directory_offset: u64,
        block_size: u64,
    ) -> Self {
        Self {
            file,
            archive_size,
            central_directory_offset,
            block_size: block_size.max(1),
            total_reclaimed_bytes: 0,
            reclaimed_ranges: Vec::new(),
            #[cfg(windows)]
            sparse_initialized: false,
        }
    }

    pub fn block_size(&self) -> u64 {
        self.block_size
    }

    /// Executes the platform hole-punch operation on an already-validated range `[offset, offset + length)`.
    fn execute_hole_punch(&mut self, offset: u64, length: u64) -> Result<(), ReclamationError> {
        // Execute fallocate punch hole syscall on Linux
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::io::AsRawFd;
            let end =
                offset
                    .checked_add(length)
                    .ok_or(ReclamationError::SafetyBoundaryViolation {
                        start: offset,
                        end: u64::MAX,
                    })?;
            let off_t = libc::off_t::try_from(offset)
                .map_err(|_| ReclamationError::SafetyBoundaryViolation { start: offset, end })?;
            let len_t = libc::off_t::try_from(length)
                .map_err(|_| ReclamationError::SafetyBoundaryViolation { start: offset, end })?;
            let fd = self.file.as_raw_fd();
            let ret = unsafe {
                libc::fallocate(
                    fd,
                    libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                    off_t,
                    len_t,
                )
            };

            if ret != 0 {
                let err = std::io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(libc::EOPNOTSUPP) | Some(libc::EINVAL) => {
                        return Err(ReclamationError::UnsupportedFilesystem);
                    }
                    _ => return Err(ReclamationError::Io(err)),
                }
            }
        }

        #[cfg(windows)]
        {
            use crate::reclamation::win_fs;
            if !self.sparse_initialized {
                if let Err(err) = win_fs::set_sparse(&self.file) {
                    if win_fs::is_unsupported_sparse_error(&err) {
                        return Err(ReclamationError::UnsupportedFilesystem);
                    }
                    return Err(ReclamationError::Io(err));
                }
                self.sparse_initialized = true;
            }

            if let Err(err) = win_fs::punch_zero_data(&self.file, offset, length) {
                if win_fs::is_unsupported_sparse_error(&err) {
                    return Err(ReclamationError::UnsupportedFilesystem);
                }
                return Err(ReclamationError::Io(err));
            }
        }

        #[cfg(target_os = "macos")]
        {
            use std::os::unix::io::AsRawFd;
            if length == 0 {
                return Ok(());
            }
            let end =
                offset
                    .checked_add(length)
                    .ok_or(ReclamationError::SafetyBoundaryViolation {
                        start: offset,
                        end: u64::MAX,
                    })?;
            let fp_offset = libc::off_t::try_from(offset)
                .map_err(|_| ReclamationError::SafetyBoundaryViolation { start: offset, end })?;
            let fp_length = libc::off_t::try_from(length)
                .map_err(|_| ReclamationError::SafetyBoundaryViolation { start: offset, end })?;
            let punch = libc::fpunchhole_t {
                fp_flags: 0,
                reserved: 0,
                fp_offset,
                fp_length,
            };
            let fd = self.file.as_raw_fd();
            let ret = unsafe { libc::fcntl(fd, libc::F_PUNCHHOLE, &punch as *const _) };
            if ret != 0 {
                let err = std::io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(libc::ENOTSUP) | Some(libc::EOPNOTSUPP) | Some(libc::EINVAL) => {
                        return Err(ReclamationError::UnsupportedFilesystem);
                    }
                    _ => return Err(ReclamationError::Io(err)),
                }
            }
        }

        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            let _ = (offset, length);
            return Err(ReclamationError::UnsupportedPlatform);
        }

        Ok(())
    }

    /// Punches an inward block-aligned sub-range for safe progressive mid-entry reclamation.
    ///
    /// Strictly validates:
    /// 1. `safe_entry_start <= safe_entry_end`
    /// 2. `safe_entry_end <= self.central_directory_offset`
    /// 3. `start >= safe_entry_start` and `end <= safe_entry_end`
    ///
    /// Returns `Ok((bytes_punched, next_safe_cursor))`:
    /// - If `end <= start` or no full `self.block_size`-aligned block fits within `[start, end)`,
    ///   returns `Ok((0, start))`.
    /// - Otherwise punches `[r_start, r_end)` and returns `Ok((r_end - r_start, r_end))`, so
    ///   passing `next_safe_cursor` as `start` on the next call yields contiguous, non-overlapping,
    ///   full-chunk punches with zero gaps or double-counting.
    pub fn punch_range_bounded(
        &mut self,
        start: u64,
        end: u64,
        safe_entry_start: u64,
        safe_entry_end: u64,
    ) -> Result<(u64, u64), ReclamationError> {
        if safe_entry_start > safe_entry_end {
            return Err(ReclamationError::SafetyBoundaryViolation {
                start: safe_entry_start,
                end: safe_entry_end,
            });
        }

        // Safety Barrier 3 (entry envelope): Must never approach Central Directory or EOCD
        if safe_entry_end > self.central_directory_offset {
            return Err(ReclamationError::CentralDirectoryViolation {
                offset: safe_entry_end,
            });
        }

        // Safety Barriers 1 & 2 (requested window): Must lie strictly within entry bounds
        if start < safe_entry_start || end > safe_entry_end {
            return Err(ReclamationError::SafetyBoundaryViolation { start, end });
        }

        if end <= start {
            return Ok((0, start));
        }

        let sub_len = end - start;
        let (r_start, length) = match compute_inward_reclaim_range(start, sub_len, self.block_size)
        {
            Some(r) => r,
            None => return Ok((0, start)),
        };

        let r_end =
            r_start
                .checked_add(length)
                .ok_or(ReclamationError::SafetyBoundaryViolation {
                    start: r_start,
                    end,
                })?;

        if r_start < start || r_start < safe_entry_start || r_end > end || r_end > safe_entry_end {
            return Err(ReclamationError::SafetyBoundaryViolation {
                start: r_start,
                end: r_end,
            });
        }

        if r_end > self.central_directory_offset {
            return Err(ReclamationError::CentralDirectoryViolation { offset: r_end });
        }

        self.execute_hole_punch(r_start, length)?;
        self.total_reclaimed_bytes = self.total_reclaimed_bytes.saturating_add(length);
        merge_byte_range(&mut self.reclaimed_ranges, r_start, r_end);
        Ok((length, r_end))
    }

    /// Punches an inward block-aligned hole in the archive for the given entry's compressed data.
    /// Returns the number of bytes reclaimed (0 if entry fits within a sub-block boundary).
    pub fn punch_entry(&mut self, entry: &ZipEntryMetadata) -> Result<u64, ReclamationError> {
        if entry.is_dir || entry.compressed_size == 0 {
            return Ok(0);
        }

        let entry_end = entry.data_offset.checked_add(entry.compressed_size).ok_or(
            ReclamationError::SafetyBoundaryViolation {
                start: entry.data_offset,
                end: u64::MAX,
            },
        )?;

        self.punch_range_bounded(entry.data_offset, entry_end, entry.data_offset, entry_end)
            .map(|(reclaimed, _)| reclaimed)
    }

    /// Punches an inward block-aligned hole for a verified non-solid single-volume RAR entry.
    ///
    /// Fails closed unless `entry.reclaimable` is true, payload bounds do not overlap the
    /// entry header, and `entry.reclaim_ceiling_offset` is present and not exceeded.
    /// Delegates to [`Self::punch_range_bounded`] so interleaved RAR headers, quick-open
    /// (`QO`), recovery record (`RR`), and end blocks stay untouched.
    pub fn punch_rar_entry(
        &mut self,
        entry: &ArchiveEntryMetadata,
    ) -> Result<u64, ReclamationError> {
        let raw_end = entry.data_end_offset();
        if !entry.reclaimable
            || entry.is_dir
            || entry.is_symlink
            || entry.is_encrypted()
            || entry.is_split
            || entry.is_solid_continuation
        {
            return Err(ReclamationError::SafetyBoundaryViolation {
                start: entry.data_offset,
                end: raw_end,
            });
        }

        if entry.compressed_size == 0 {
            return Ok(0);
        }

        let entry_end =
            entry
                .checked_data_end_offset()
                .ok_or(ReclamationError::SafetyBoundaryViolation {
                    start: entry.data_offset,
                    end: u64::MAX,
                })?;

        if let Some(header_end) = entry.header_end_offset {
            if entry.data_offset < header_end {
                return Err(ReclamationError::SafetyBoundaryViolation {
                    start: entry.data_offset,
                    end: entry_end,
                });
            }
        }

        let ceiling =
            entry
                .reclaim_ceiling_offset
                .ok_or(ReclamationError::SafetyBoundaryViolation {
                    start: entry.data_offset,
                    end: entry_end,
                })?;

        if entry_end > ceiling || entry_end > self.central_directory_offset {
            return Err(ReclamationError::CentralDirectoryViolation { offset: entry_end });
        }

        self.punch_range_bounded(entry.data_offset, entry_end, entry.data_offset, entry_end)
            .map(|(reclaimed, _)| reclaimed)
    }

    pub fn total_reclaimed_bytes(&self) -> u64 {
        self.total_reclaimed_bytes
    }

    pub fn reclaimed_ranges(&self) -> &[(u64, u64)] {
        &self.reclaimed_ranges
    }

    pub fn archive_size(&self) -> u64 {
        self.archive_size
    }
}

/// Crash-safe tail truncator for reclaiming archive space from the end backward
/// on filesystems that do not support sparse hole punching (e.g., HFS+, FAT32, exFAT).
///
/// Enforces:
/// - Never grows the file (`new_len > current_len` is rejected).
/// - Never truncates below `min_keep_offset`.
/// - Idempotent when `new_len == current_len` (returns `Ok(0)` without syncing).
/// - Syncs file data and metadata (`sync_all`) after every truncation.
pub struct ArchiveTailTruncator {
    file: File,
    initial_len: u64,
    current_len: u64,
    min_keep_offset: u64,
    total_reclaimed_bytes: u64,
}

impl ArchiveTailTruncator {
    pub fn new(file: File, min_keep_offset: u64) -> Result<Self, ReclamationError> {
        let current_len = file.metadata()?.len();
        if min_keep_offset > current_len {
            return Err(ReclamationError::InvalidTruncation {
                target: min_keep_offset,
                current_len,
                min_keep_offset,
            });
        }
        Ok(Self {
            file,
            initial_len: current_len,
            current_len,
            min_keep_offset,
            total_reclaimed_bytes: 0,
        })
    }

    /// Truncates the archive file down to `new_len`, syncing metadata durably.
    ///
    /// Returns the number of logical bytes removed (`0` if `new_len == current_len`).
    /// Refuses to grow the file or truncate past `min_keep_offset`.
    pub fn truncate_to(&mut self, new_len: u64) -> Result<u64, ReclamationError> {
        if new_len > self.current_len || new_len < self.min_keep_offset {
            return Err(ReclamationError::InvalidTruncation {
                target: new_len,
                current_len: self.current_len,
                min_keep_offset: self.min_keep_offset,
            });
        }

        if new_len == self.current_len {
            return Ok(0);
        }

        self.file.set_len(new_len)?;
        self.file.sync_all()?;

        let reclaimed = self.current_len - new_len;
        self.current_len = new_len;
        self.total_reclaimed_bytes = self.total_reclaimed_bytes.saturating_add(reclaimed);
        Ok(reclaimed)
    }

    pub fn set_min_keep_offset(&mut self, min_keep_offset: u64) -> Result<(), ReclamationError> {
        if min_keep_offset > self.current_len {
            return Err(ReclamationError::InvalidTruncation {
                target: min_keep_offset,
                current_len: self.current_len,
                min_keep_offset: self.min_keep_offset,
            });
        }
        self.min_keep_offset = min_keep_offset;
        Ok(())
    }

    pub fn initial_len(&self) -> u64 {
        self.initial_len
    }

    pub fn current_len(&self) -> u64 {
        self.current_len
    }

    pub fn min_keep_offset(&self) -> u64 {
        self.min_keep_offset
    }

    pub fn total_reclaimed_bytes(&self) -> u64 {
        self.total_reclaimed_bytes
    }

    pub fn into_file(self) -> File {
        self.file
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compute_inward_reclaim_range() {
        // Case 1: Sub-block entries (less than 4096 bytes) -> None
        assert_eq!(compute_inward_reclaim_range(0, 100, 4096), None);
        assert_eq!(compute_inward_reclaim_range(100, 3900, 4096), None);
        assert_eq!(compute_inward_reclaim_range(4000, 200, 4096), None); // crosses boundary but spans no full block

        // Case 2: Exactly block-aligned
        assert_eq!(
            compute_inward_reclaim_range(4096, 4096, 4096),
            Some((4096, 4096))
        );
        assert_eq!(compute_inward_reclaim_range(0, 8192, 4096), Some((0, 8192)));

        // Case 3: Inward alignment from unaligned edges
        // Data range: [100, 9000).
        // R_start = ceil(100/4096)*4096 = 4096
        // R_end   = floor(9000/4096)*4096 = 8192
        // Reclaimed: [4096, 8192), length 4096
        assert_eq!(
            compute_inward_reclaim_range(100, 8900, 4096),
            Some((4096, 4096))
        );

        // Data range: [5000, 15000).
        // R_start = ceil(5000/4096)*4096 = 8192
        // R_end   = floor(15000/4096)*4096 = 12288
        // Reclaimed: [8192, 12288), length 4096
        assert_eq!(
            compute_inward_reclaim_range(5000, 10000, 4096),
            Some((8192, 4096))
        );

        // Large 1 MB entry at offset 100
        // Data range: [100, 1048676).
        // R_start = 4096
        // R_end = floor(1048676/4096)*4096 = 1048576 (256 * 4096)
        // Length = 1044480 (255 * 4096)
        assert_eq!(
            compute_inward_reclaim_range(100, 1048576, 4096),
            Some((4096, 1044480))
        );

        // Zip64 200 GiB+ range with 64 KiB NTFS sparse granularity
        let base_200g: u64 = 200 * 1024 * 1024 * 1024 + 123;
        let len_70g: u64 = 70 * 1024 * 1024 * 1024;
        let bs = 65_536;
        let (rs, rl) = compute_inward_reclaim_range(base_200g, len_70g, bs).unwrap();
        assert_eq!(rs % bs, 0);
        assert_eq!(rl % bs, 0);
        assert!(rs >= base_200g);
        assert!(rs + rl <= base_200g + len_70g);
        assert!(base_200g + len_70g - (rs + rl) < bs);
        assert!(rs - base_200g < bs);

        // Overflow safety
        assert_eq!(compute_inward_reclaim_range(u64::MAX - 10, 20, 4096), None);
    }

    #[test]
    fn test_punch_range_bounded_progressive_and_barriers() {
        use std::io::{Read, Seek, SeekFrom, Write};
        use tempfile::NamedTempFile;

        let bs: u64 = 65_536;
        // Simulated file layout:
        // [0, 100)            -> LFH header (must stay intact)
        // [100, 524_400)      -> entry compressed data (524_300 B, unaligned start & end)
        // [524_400, 589_824)  -> simulated Central Directory + EOCD (must stay intact)
        let entry_start: u64 = 100;
        let entry_end: u64 = 524_400;
        let cd_offset: u64 = entry_end;
        let total_size: u64 = 589_824; // exact 9 × 64 KiB so GetCompressedFileSizeW has no tail rounding

        let mut tmp = NamedTempFile::new().unwrap();
        let pattern: Vec<u8> = (0..total_size as usize)
            .map(|i| ((i.wrapping_mul(37) % 251) as u8) | 1)
            .collect();
        tmp.write_all(&pattern).unwrap();
        tmp.flush().unwrap();

        let path = tmp.path().to_path_buf();
        let before = crate::reclamation::get_physical_allocated_bytes(&path).unwrap();

        let mut puncher =
            ArchiveHolePuncher::with_block_size(tmp.reopen().unwrap(), total_size, cd_offset, bs);
        assert_eq!(puncher.block_size(), bs);

        // Barrier checks must fail without touching file
        assert!(matches!(
            puncher.punch_range_bounded(99, 200_000, entry_start, entry_end),
            Err(ReclamationError::SafetyBoundaryViolation { .. })
        ));
        assert!(matches!(
            puncher.punch_range_bounded(entry_start, entry_end + 1, entry_start, entry_end),
            Err(ReclamationError::SafetyBoundaryViolation { .. })
        ));
        assert!(matches!(
            puncher.punch_range_bounded(entry_start, cd_offset, entry_start, cd_offset + 1),
            Err(ReclamationError::CentralDirectoryViolation { .. })
        ));
        assert!(matches!(
            puncher.punch_range_bounded(entry_start, entry_start, 200, 100),
            Err(ReclamationError::SafetyBoundaryViolation { .. })
        ));

        // Progressive steps across the entry:
        let mut cursor = entry_start;

        // Step 1: end <= start -> no-op
        assert_eq!(
            puncher
                .punch_range_bounded(cursor, cursor, entry_start, entry_end)
                .unwrap(),
            (0, cursor)
        );

        // Step 2: advance to 100_000 -> no full 64 KiB chunk inside [100, 100_000)
        // since ceil(100/65536)=65536 and floor(100_000/65536)=65536
        let (reclaimed, next) = puncher
            .punch_range_bounded(cursor, 100_000, entry_start, entry_end)
            .unwrap();
        assert_eq!((reclaimed, next), (0, entry_start));
        cursor = next;

        // Step 3: advance to 250_000 -> punches [65_536, 196_608) = 131_072 B (2×64 KiB)
        let (reclaimed, next) = puncher
            .punch_range_bounded(cursor, 250_000, entry_start, entry_end)
            .unwrap();
        assert_eq!(reclaimed, 131_072);
        assert_eq!(next, 196_608);
        cursor = next;

        // Step 4: advance slightly to 210_000 -> no new full 64 KiB chunk
        let (reclaimed, next) = puncher
            .punch_range_bounded(cursor, 210_000, entry_start, entry_end)
            .unwrap();
        assert_eq!((reclaimed, next), (0, 196_608));
        cursor = next;

        // Step 5: verify unread tail [196_608, entry_end) and header [0, 65_536) are intact mid-stream!
        {
            let mut reader = tmp.reopen().unwrap();
            let mut buf = vec![0u8; total_size as usize];
            reader.seek(SeekFrom::Start(0)).unwrap();
            reader.read_exact(&mut buf).unwrap();
            assert_eq!(&buf[..65_536], &pattern[..65_536]);
            assert!(buf[65_536..196_608].iter().all(|&b| b == 0));
            assert_eq!(&buf[196_608..], &pattern[196_608..]);
        }

        // Step 6: finish entry up to entry_end (524_400) -> punches [196_608, 524_288) = 327_680 B (5×64 KiB)
        let (reclaimed, next) = puncher
            .punch_range_bounded(cursor, entry_end, entry_start, entry_end)
            .unwrap();
        assert_eq!(reclaimed, 327_680);
        assert_eq!(next, 524_288);
        assert_eq!(puncher.total_reclaimed_bytes(), 458_752); // 7 × 65_536

        drop(puncher);

        // Physical allocation on disk must have dropped by exact 458,752 B on NTFS/Linux sparse FS
        let after = crate::reclamation::get_physical_allocated_bytes(&path).unwrap();
        assert_eq!(
            before.saturating_sub(after),
            458_752,
            "expected exact 7×64 KiB freed (before={}, after={})",
            before,
            after
        );

        // Final integrity check: header edge, trailing edge, and CD/EOCD completely intact
        let mut reader = tmp.reopen().unwrap();
        let mut buf = vec![0u8; total_size as usize];
        reader.seek(SeekFrom::Start(0)).unwrap();
        reader.read_exact(&mut buf).unwrap();
        assert_eq!(&buf[..65_536], &pattern[..65_536]);
        assert!(buf[65_536..524_288].iter().all(|&b| b == 0));
        assert_eq!(&buf[524_288..], &pattern[524_288..]);
    }

    fn make_rar_entry(
        data_offset: u64,
        compressed_size: u64,
        header_end_offset: Option<u64>,
        reclaim_ceiling_offset: Option<u64>,
    ) -> ArchiveEntryMetadata {
        ArchiveEntryMetadata {
            index: 0,
            name: "file.bin".to_string(),
            compressed_size,
            uncompressed_size: compressed_size,
            compression_method: crate::archive::CompressionMethod::Stored,
            crc32: 0,
            local_header_offset: 0,
            data_offset,
            is_dir: false,
            is_symlink: false,
            external_attributes: 0o100644 << 16,
            general_purpose_flags: 0,
            state: crate::archive::EntryState::Pending,
            is_encrypted: false,
            has_crc32: true,
            is_solid_continuation: false,
            is_split: false,
            unix_mode: Some(0o644),
            reclaimable: true,
            symlink_target: None,
            blake2sp: None,
            header_end_offset,
            reclaim_ceiling_offset,
        }
    }

    #[test]
    fn test_punch_rar_entry_fail_closed_guards_and_interleaved_headers() {
        use std::io::{Read, Seek, SeekFrom, Write};
        use tempfile::NamedTempFile;

        let bs: u64 = 4096;
        // Simulated RAR5 layout with interleaved header and trailing QO/RR/end blocks:
        // [0, 100)            -> RAR5 sig + main + file1 header (must stay intact)
        // [100, 16_500)       -> file1 payload (reclaimable, ceiling = 16_500)
        // [16_500, 16_700)    -> file2 header (must stay intact)
        // [16_700, 33_000)    -> file2 payload (reclaimable, ceiling = 33_000)
        // [33_000, 40_960)    -> trailing QO / RR / end blocks (archive ceiling = 33_000)
        let total_size: u64 = 40_960;
        let archive_ceiling: u64 = 33_000;

        let mut tmp = NamedTempFile::new().unwrap();
        let pattern: Vec<u8> = (0..total_size as usize)
            .map(|i| ((i.wrapping_mul(29) % 251) as u8) | 1)
            .collect();
        tmp.write_all(&pattern).unwrap();
        tmp.flush().unwrap();

        let mut puncher = ArchiveHolePuncher::with_block_size(
            tmp.reopen().unwrap(),
            total_size,
            archive_ceiling,
            bs,
        );

        // 1. Non-reclaimable entry fails closed
        let mut e_non_rec = make_rar_entry(100, 16_400, Some(100), Some(16_500));
        e_non_rec.reclaimable = false;
        assert!(matches!(
            puncher.punch_rar_entry(&e_non_rec),
            Err(ReclamationError::SafetyBoundaryViolation { .. })
        ));

        // 2. Missing ceiling fails closed
        let e_no_ceiling = make_rar_entry(100, 16_400, Some(100), None);
        assert!(matches!(
            puncher.punch_rar_entry(&e_no_ceiling),
            Err(ReclamationError::SafetyBoundaryViolation { .. })
        ));

        // 3. Payload extending past entry ceiling fails closed
        let e_past_ceiling = make_rar_entry(100, 16_401, Some(100), Some(16_500));
        assert!(matches!(
            puncher.punch_rar_entry(&e_past_ceiling),
            Err(ReclamationError::CentralDirectoryViolation { offset: 16_501 })
        ));

        // 4. Payload extending past archive ceiling fails closed even if entry ceiling is higher
        let e_past_arch = make_rar_entry(16_700, 16_301, Some(16_700), Some(40_960));
        assert!(matches!(
            puncher.punch_rar_entry(&e_past_arch),
            Err(ReclamationError::CentralDirectoryViolation { offset: 33_001 })
        ));

        // 5. Payload overlapping its own header fails closed
        let e_hdr_overlap = make_rar_entry(99, 16_401, Some(100), Some(16_500));
        assert!(matches!(
            puncher.punch_rar_entry(&e_hdr_overlap),
            Err(ReclamationError::SafetyBoundaryViolation { .. })
        ));

        // 6. Encrypted / split / solid continuation / dir / symlink fail closed even if reclaimable=true
        let mut e_enc = make_rar_entry(100, 16_400, Some(100), Some(16_500));
        e_enc.is_encrypted = true;
        assert!(matches!(
            puncher.punch_rar_entry(&e_enc),
            Err(ReclamationError::SafetyBoundaryViolation { .. })
        ));
        let mut e_split = make_rar_entry(100, 16_400, Some(100), Some(16_500));
        e_split.is_split = true;
        assert!(matches!(
            puncher.punch_rar_entry(&e_split),
            Err(ReclamationError::SafetyBoundaryViolation { .. })
        ));
        let mut e_solid = make_rar_entry(100, 16_400, Some(100), Some(16_500));
        e_solid.is_solid_continuation = true;
        assert!(matches!(
            puncher.punch_rar_entry(&e_solid),
            Err(ReclamationError::SafetyBoundaryViolation { .. })
        ));
        let mut e_dir = make_rar_entry(100, 16_400, Some(100), Some(16_500));
        e_dir.is_dir = true;
        assert!(matches!(
            puncher.punch_rar_entry(&e_dir),
            Err(ReclamationError::SafetyBoundaryViolation { .. })
        ));
        let mut e_sym = make_rar_entry(100, 16_400, Some(100), Some(16_500));
        e_sym.is_symlink = true;
        assert!(matches!(
            puncher.punch_rar_entry(&e_sym),
            Err(ReclamationError::SafetyBoundaryViolation { .. })
        ));

        // 7. Overflow fails closed
        let e_overflow = make_rar_entry(u64::MAX - 10, 20, Some(0), Some(u64::MAX));
        assert!(matches!(
            puncher.punch_rar_entry(&e_overflow),
            Err(ReclamationError::SafetyBoundaryViolation { .. })
        ));

        // 8. Valid entries punch inward only: interleaved header [16_384, 20_480) and tail [32_768, 40_960) stay intact
        let e1 = make_rar_entry(100, 16_400, Some(100), Some(16_500)); // punches [4096, 16384) = 12288 B
        let e2 = make_rar_entry(16_700, 16_300, Some(16_700), Some(33_000)); // punches [20480, 32768) = 12288 B
        assert_eq!(puncher.punch_rar_entry(&e1).unwrap(), 12_288);
        assert_eq!(puncher.punch_rar_entry(&e2).unwrap(), 12_288);
        assert_eq!(puncher.total_reclaimed_bytes(), 24_576);
        drop(puncher);

        let mut reader = tmp.reopen().unwrap();
        let mut buf = vec![0u8; total_size as usize];
        reader.seek(SeekFrom::Start(0)).unwrap();
        reader.read_exact(&mut buf).unwrap();
        assert_eq!(&buf[..4096], &pattern[..4096]);
        assert!(buf[4096..16_384].iter().all(|&b| b == 0));
        assert_eq!(&buf[16_384..20_480], &pattern[16_384..20_480]);
        assert!(buf[20_480..32_768].iter().all(|&b| b == 0));
        assert_eq!(&buf[32_768..], &pattern[32_768..]);
    }

    #[test]
    fn test_archive_tail_truncator_shrink_barrier_idempotent_and_no_grow() {
        use std::io::Write;
        use tempfile::NamedTempFile;

        let total_size: u64 = 262_144; // 64 × 4 KiB
        let min_keep: u64 = 65_536; // 16 × 4 KiB protected prefix

        let mut tmp = NamedTempFile::new().unwrap();
        let pattern: Vec<u8> = (0..total_size as usize)
            .map(|i| ((i.wrapping_mul(17) % 251) as u8) | 1)
            .collect();
        tmp.write_all(&pattern).unwrap();
        tmp.flush().unwrap();

        let path = tmp.path().to_path_buf();
        let initial_physical = crate::reclamation::get_physical_allocated_bytes(&path).unwrap();
        assert!(initial_physical >= total_size);

        // Barrier beyond EOF fails on construction.
        assert!(matches!(
            ArchiveTailTruncator::new(tmp.reopen().unwrap(), total_size + 1),
            Err(ReclamationError::InvalidTruncation { .. })
        ));

        let mut truncator = ArchiveTailTruncator::new(tmp.reopen().unwrap(), min_keep).unwrap();
        assert_eq!(truncator.initial_len(), total_size);
        assert_eq!(truncator.current_len(), total_size);
        assert_eq!(truncator.min_keep_offset(), min_keep);
        assert_eq!(truncator.total_reclaimed_bytes(), 0);

        // Refuses to grow file.
        assert!(matches!(
            truncator.truncate_to(total_size + 1),
            Err(ReclamationError::InvalidTruncation { .. })
        ));
        assert_eq!(truncator.current_len(), total_size);

        // Refuses to truncate below min_keep_offset barrier.
        assert!(matches!(
            truncator.truncate_to(min_keep - 1),
            Err(ReclamationError::InvalidTruncation { .. })
        ));
        assert_eq!(truncator.current_len(), total_size);

        // Refuses setting barrier past current_len.
        assert!(matches!(
            truncator.set_min_keep_offset(total_size + 1),
            Err(ReclamationError::InvalidTruncation { .. })
        ));

        // First shrink: 262_144 -> 131_072 (reclaims 131_072 B).
        assert_eq!(truncator.truncate_to(131_072).unwrap(), 131_072);
        assert_eq!(truncator.current_len(), 131_072);
        assert_eq!(truncator.total_reclaimed_bytes(), 131_072);
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 131_072);

        // Idempotent double-truncate returns 0 bytes reclaimed.
        assert_eq!(truncator.truncate_to(131_072).unwrap(), 0);
        assert_eq!(truncator.total_reclaimed_bytes(), 131_072);

        // Refuses growing back to original size after shrink.
        assert!(matches!(
            truncator.truncate_to(total_size),
            Err(ReclamationError::InvalidTruncation { .. })
        ));

        // Truncate right down to the barrier (min_keep = 65_536).
        assert_eq!(truncator.truncate_to(min_keep).unwrap(), 65_536);
        assert_eq!(truncator.current_len(), min_keep);
        assert_eq!(truncator.total_reclaimed_bytes(), total_size - min_keep);

        // Idempotent at barrier.
        assert_eq!(truncator.truncate_to(min_keep).unwrap(), 0);

        // Lowering barrier enables further reclamation down to 0.
        truncator.set_min_keep_offset(0).unwrap();
        assert_eq!(truncator.min_keep_offset(), 0);
        // Before final truncate, verify prefix bytes are completely intact.
        assert_eq!(std::fs::read(&path).unwrap(), pattern[..min_keep as usize]);
        let physical_at_barrier = crate::reclamation::get_physical_allocated_bytes(&path).unwrap();
        assert!(
            physical_at_barrier < initial_physical,
            "physical bytes should shrink (before={initial_physical}, after={physical_at_barrier})"
        );

        assert_eq!(truncator.truncate_to(0).unwrap(), min_keep);
        assert_eq!(truncator.current_len(), 0);
        assert_eq!(truncator.total_reclaimed_bytes(), total_size);
        let _file = truncator.into_file();
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
        assert_eq!(
            crate::reclamation::get_physical_allocated_bytes(&path).unwrap(),
            0
        );
    }

    #[test]
    fn test_reclaim_mode_default_and_serde() {
        assert_eq!(ReclaimMode::default(), ReclaimMode::Auto);
        assert_eq!(ReclaimMode::Auto.to_string(), "auto");
        assert_eq!(ReclaimMode::HolePunch.to_string(), "hole-punch");
        assert_eq!(ReclaimMode::TailTruncate.to_string(), "tail-truncate");

        for mode in [
            ReclaimMode::Auto,
            ReclaimMode::HolePunch,
            ReclaimMode::TailTruncate,
        ] {
            let json = serde_json::to_string(&mode).unwrap();
            let decoded: ReclaimMode = serde_json::from_str(&json).unwrap();
            assert_eq!(decoded, mode);
        }
        assert_eq!(
            serde_json::from_str::<ReclaimMode>("\"tail-truncate\"").unwrap(),
            ReclaimMode::TailTruncate
        );
    }
}
