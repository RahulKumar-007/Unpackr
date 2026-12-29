use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use super::entry::{ArchiveEntryMetadata, CompressionMethod, EntryState, ZipEntryMetadata};
use super::format::ArchiveFormat;
use super::identity::compute_archive_identity;
use super::zip_crypto::{WinZipAesInfo, WinZipAesVersion, ZipEncryptionInfo};

pub const SIGNATURE_LOCAL_FILE_HEADER: u32 = 0x04034b50;
pub const SIGNATURE_CENTRAL_DIRECTORY: u32 = 0x02014b50;
pub const SIGNATURE_ZIP64_EOCD_RECORD: u32 = 0x06064b50;
pub const SIGNATURE_ZIP64_EOCD_LOCATOR: u32 = 0x07064b50;
pub const SIGNATURE_EOCD: u32 = 0x06054b50;

/// Format-agnostic archive inspection summary shared by ZIP, RAR4, and RAR5.
///
/// Backward-compatible with existing v1 ZIP JSON representations: all fields added
/// beyond the original ZIP schema carry `#[serde(default)]`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveInspection {
    pub path: PathBuf,
    pub file_size: u64,
    pub identity: String,
    pub total_entries: usize,
    pub total_uncompressed_size: u64,
    pub total_compressed_size: u64,
    /// Metadata ceiling offset for safe in-place hole punching:
    /// Central Directory offset for ZIP, or the first trailing service/end block
    /// (or EOF) after the last file payload for non-solid RAR.
    pub central_directory_offset: u64,
    pub central_directory_size: u64,
    pub is_zip64: bool,
    pub has_overlapping_entries: bool,
    pub entries: Vec<ArchiveEntryMetadata>,

    // --- Additive format-agnostic fields (all #[serde(default)]) ---
    #[serde(default)]
    pub format: ArchiveFormat,
    #[serde(default)]
    pub is_solid: bool,
    #[serde(default)]
    pub is_multi_volume: bool,
    #[serde(default)]
    pub has_encrypted_headers: bool,
    #[serde(default)]
    pub reclaim_supported: bool,
    #[serde(default)]
    pub stream_reclaim_supported: bool,
    #[serde(default)]
    pub reclaim_blocked_reason: Option<String>,
    #[serde(default)]
    pub volumes: Vec<PathBuf>,
    /// Explicit metadata ceiling offset (mirrors `central_directory_offset`).
    #[serde(default)]
    pub reclaim_ceiling_offset: Option<u64>,
}

/// Backward-compatible alias for [`ArchiveInspection`].
pub type ZipArchiveInspection = ArchiveInspection;

impl ArchiveInspection {
    /// Returns `true` when safe progressive tail truncation (`ArchiveTailTruncator`)
    /// is supported for this archive (single-volume, non-overlapping, unencrypted ZIP
    /// whose Central Directory sits cleanly past all entry payloads).
    pub fn tail_truncate_supported(&self) -> bool {
        self.format == ArchiveFormat::Zip
            && !self.is_multi_volume
            && !self.has_overlapping_entries
            && self.reclaim_supported
            && self
                .entries
                .iter()
                .all(|e| !e.is_encrypted() && e.data_end_offset() <= self.central_directory_offset)
    }
}

pub struct ZipInspector;

impl ZipInspector {
    /// Inspects an archive on disk completely without loading entry data into memory.
    /// Streams headers and computes exact offsets, sizes, and metadata.
    pub fn inspect(path: &Path) -> Result<ZipArchiveInspection> {
        let mut file =
            File::open(path).with_context(|| format!("Failed to open archive at {:?}", path))?;
        let file_size = file.metadata()?.len();

        if file_size < 22 {
            bail!(
                "File is too small to be a valid ZIP archive (size: {} bytes)",
                file_size
            );
        }

        let identity = compute_archive_identity(path)?;

        // 1. Locate and parse EOCD
        let eocd_info = Self::find_and_parse_eocd(&mut file, file_size)?;

        // 2. Check for Zip64
        let (cd_offset, cd_size, total_entries, is_zip64) =
            Self::check_zip64(&mut file, file_size, &eocd_info)?;

        // 3. Parse Central Directory headers
        let mut entries = Self::parse_central_directory(&mut file, cd_offset, total_entries)?;

        // 4. Inspect Local File Headers to find exact data offsets and validate boundaries
        for entry in &mut entries {
            if entry.local_header_offset >= cd_offset {
                bail!(
                    "Corrupt archive: entry '{}' local header offset ({}) is at or past central directory offset ({})",
                    entry.name,
                    entry.local_header_offset,
                    cd_offset
                );
            }

            let data_offset = Self::resolve_data_offset(&mut file, entry.local_header_offset)?;
            entry.data_offset = data_offset;

            let data_end = entry.checked_data_end_offset().ok_or_else(|| {
                anyhow!(
                    "Corrupt archive: entry '{}' data range overflows u64 (data_offset={}, compressed_size={})",
                    entry.name,
                    entry.data_offset,
                    entry.compressed_size
                )
            })?;

            if data_end > cd_offset {
                bail!(
                    "Corrupt archive: entry '{}' compressed data range ends at {}, exceeding central directory offset ({})",
                    entry.name,
                    data_end,
                    cd_offset
                );
            }
        }

        // 5. Detect overlapping payload ranges (e.g. Fifield non-linear zip bomb)
        let has_overlapping_entries = Self::detect_overlapping_entries(&entries);
        let reclaim_supported = !has_overlapping_entries;
        let stream_reclaim_supported = !has_overlapping_entries;
        let reclaim_blocked_reason = if has_overlapping_entries {
            Some("Archive contains overlapping entry payloads".to_string())
        } else {
            None
        };
        for entry in &mut entries {
            entry.header_end_offset = Some(entry.data_offset);
            entry.reclaim_ceiling_offset = Some(cd_offset);
            entry.reclaimable = reclaim_supported && !entry.is_encrypted();
        }

        let total_uncompressed_size = entries
            .iter()
            .try_fold(0u64, |acc, e| acc.checked_add(e.uncompressed_size))
            .ok_or_else(|| anyhow!("Corrupt archive: total uncompressed size overflows u64"))?;
        let total_compressed_size = entries
            .iter()
            .try_fold(0u64, |acc, e| acc.checked_add(e.compressed_size))
            .ok_or_else(|| anyhow!("Corrupt archive: total compressed size overflows u64"))?;

        Ok(ArchiveInspection {
            path: path.to_path_buf(),
            file_size,
            identity,
            total_entries: entries.len(),
            total_uncompressed_size,
            total_compressed_size,
            central_directory_offset: cd_offset,
            central_directory_size: cd_size,
            is_zip64,
            has_overlapping_entries,
            entries,
            format: ArchiveFormat::Zip,
            is_solid: false,
            is_multi_volume: false,
            has_encrypted_headers: false,
            reclaim_supported,
            stream_reclaim_supported,
            reclaim_blocked_reason,
            volumes: vec![path.to_path_buf()],
            reclaim_ceiling_offset: Some(cd_offset),
        })
    }

    /// Detects if any distinct entries in the archive share overlapping compressed data intervals.
    /// Overlapping intervals indicate non-standard archives or Fifield-style zip bombs.
    pub fn detect_overlapping_entries(entries: &[ZipEntryMetadata]) -> bool {
        let mut intervals: Vec<(u64, u64)> = entries
            .iter()
            .filter(|e| e.compressed_size > 0)
            .map(|e| (e.data_offset, e.data_end_offset()))
            .collect();

        if intervals.len() <= 1 {
            return false;
        }

        intervals.sort_unstable_by_key(|&(start, _)| start);

        for i in 0..intervals.len() - 1 {
            let (_, end_prev) = intervals[i];
            let (start_curr, _) = intervals[i + 1];
            if start_curr < end_prev {
                return true;
            }
        }

        false
    }
}

struct EocdRecord {
    offset_in_file: u64,
    total_entries: u16,
    cd_size: u32,
    cd_offset: u32,
}

impl ZipInspector {
    fn find_and_parse_eocd(file: &mut File, file_size: u64) -> Result<EocdRecord> {
        // EOCD is at least 22 bytes, comment can be up to 65535 bytes
        let max_search = (file_size.min(65535 + 22)) as usize;
        let mut buf = vec![0u8; max_search];
        let search_start = file_size - max_search as u64;
        file.seek(SeekFrom::Start(search_start))?;
        file.read_exact(&mut buf)?;

        // Search backwards for signature 0x06054b50 (PK\x05\x06)
        let sig = [0x50, 0x4b, 0x05, 0x06];
        let mut eocd_pos = None;

        for i in (0..=max_search.saturating_sub(22)).rev() {
            if buf[i..i + 4] == sig {
                let comment_len = u16::from_le_bytes([buf[i + 20], buf[i + 21]]) as usize;
                if i + 22 + comment_len <= max_search {
                    eocd_pos = Some(i);
                    break;
                }
            }
        }

        let pos = match eocd_pos {
            Some(p) => p,
            None => bail!("End of Central Directory (EOCD) signature not found in archive"),
        };

        let offset_in_file = search_start + pos as u64;
        let disk_num = u16::from_le_bytes([buf[pos + 4], buf[pos + 5]]);
        let cd_disk = u16::from_le_bytes([buf[pos + 6], buf[pos + 7]]);
        if disk_num != 0 || cd_disk != 0 {
            bail!("Multi-disk ZIP archives are not supported");
        }

        let total_entries = u16::from_le_bytes([buf[pos + 10], buf[pos + 11]]);
        let cd_size =
            u32::from_le_bytes([buf[pos + 12], buf[pos + 13], buf[pos + 14], buf[pos + 15]]);
        let cd_offset =
            u32::from_le_bytes([buf[pos + 16], buf[pos + 17], buf[pos + 18], buf[pos + 19]]);

        Ok(EocdRecord {
            offset_in_file,
            total_entries,
            cd_size,
            cd_offset,
        })
    }

    fn check_zip64(
        file: &mut File,
        file_size: u64,
        eocd: &EocdRecord,
    ) -> Result<(u64, u64, u64, bool)> {
        let needs_zip64 = eocd.cd_offset == 0xFFFF_FFFF
            || eocd.cd_size == 0xFFFF_FFFF
            || eocd.total_entries == 0xFFFF;

        // Zip64 EOCD Locator is 20 bytes preceding the standard EOCD
        if eocd.offset_in_file >= 20 {
            let locator_offset = eocd.offset_in_file - 20;
            file.seek(SeekFrom::Start(locator_offset))?;
            let mut loc_buf = [0u8; 20];
            if file.read_exact(&mut loc_buf).is_ok() {
                let sig = u32::from_le_bytes([loc_buf[0], loc_buf[1], loc_buf[2], loc_buf[3]]);
                if sig == SIGNATURE_ZIP64_EOCD_LOCATOR {
                    let zip64_eocd_offset = u64::from_le_bytes([
                        loc_buf[8],
                        loc_buf[9],
                        loc_buf[10],
                        loc_buf[11],
                        loc_buf[12],
                        loc_buf[13],
                        loc_buf[14],
                        loc_buf[15],
                    ]);

                    let rec_end = zip64_eocd_offset
                        .checked_add(56)
                        .ok_or_else(|| anyhow!("Corrupt Zip64 EOCD offset overflows u64"))?;
                    if rec_end > file_size {
                        bail!(
                            "Corrupt Zip64 EOCD record range [{}..{}) exceeds file size {}",
                            zip64_eocd_offset,
                            rec_end,
                            file_size
                        );
                    }

                    file.seek(SeekFrom::Start(zip64_eocd_offset))?;
                    let mut rec_buf = [0u8; 56];
                    file.read_exact(&mut rec_buf).with_context(|| {
                        format!(
                            "Failed to read Zip64 EOCD record at offset {}",
                            zip64_eocd_offset
                        )
                    })?;
                    let rec_sig =
                        u32::from_le_bytes([rec_buf[0], rec_buf[1], rec_buf[2], rec_buf[3]]);
                    if rec_sig != SIGNATURE_ZIP64_EOCD_RECORD {
                        bail!(
                            "Invalid Zip64 EOCD record signature at offset {}: 0x{:08X}",
                            zip64_eocd_offset,
                            rec_sig
                        );
                    }

                    let total_entries = u64::from_le_bytes([
                        rec_buf[32],
                        rec_buf[33],
                        rec_buf[34],
                        rec_buf[35],
                        rec_buf[36],
                        rec_buf[37],
                        rec_buf[38],
                        rec_buf[39],
                    ]);
                    let cd_size = u64::from_le_bytes([
                        rec_buf[40],
                        rec_buf[41],
                        rec_buf[42],
                        rec_buf[43],
                        rec_buf[44],
                        rec_buf[45],
                        rec_buf[46],
                        rec_buf[47],
                    ]);
                    let cd_offset = u64::from_le_bytes([
                        rec_buf[48],
                        rec_buf[49],
                        rec_buf[50],
                        rec_buf[51],
                        rec_buf[52],
                        rec_buf[53],
                        rec_buf[54],
                        rec_buf[55],
                    ]);

                    let cd_end = cd_offset.checked_add(cd_size).ok_or_else(|| {
                        anyhow!("Corrupt Zip64 central directory range overflows u64")
                    })?;
                    if cd_end > file_size {
                        bail!(
                            "Corrupt Zip64 central directory range [{}..{}) exceeds file size {}",
                            cd_offset,
                            cd_end,
                            file_size
                        );
                    }

                    return Ok((cd_offset, cd_size, total_entries, true));
                }
            }
        }

        if needs_zip64 {
            bail!(
                "Archive EOCD contains 32-bit sentinel values (cd_offset=0x{:08X}, cd_size=0x{:08X}, entries=0x{:04X}) but no valid Zip64 EOCD record was found",
                eocd.cd_offset,
                eocd.cd_size,
                eocd.total_entries
            );
        }

        let cd_offset = eocd.cd_offset as u64;
        let cd_size = eocd.cd_size as u64;
        let cd_end = cd_offset
            .checked_add(cd_size)
            .ok_or_else(|| anyhow!("Corrupt central directory range overflows u64"))?;
        if cd_end > file_size {
            bail!(
                "Corrupt central directory range [{}..{}) exceeds file size {}",
                cd_offset,
                cd_end,
                file_size
            );
        }

        // Standard 32-bit ZIP
        Ok((cd_offset, cd_size, eocd.total_entries as u64, false))
    }

    fn parse_central_directory(
        file: &mut File,
        cd_offset: u64,
        total_entries: u64,
    ) -> Result<Vec<ZipEntryMetadata>> {
        file.seek(SeekFrom::Start(cd_offset))?;
        let mut reader = BufReader::with_capacity(65536, file);
        let mut entries = Vec::with_capacity(total_entries.min(100_000) as usize);

        for idx in 0..total_entries {
            let mut header = [0u8; 46];
            if let Err(e) = reader.read_exact(&mut header) {
                bail!("Failed to read central directory entry {}: {}", idx, e);
            }

            let sig = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
            if sig != SIGNATURE_CENTRAL_DIRECTORY {
                bail!(
                    "Invalid central directory signature at entry {}: 0x{:08X}",
                    idx,
                    sig
                );
            }

            let gp_flags = u16::from_le_bytes([header[8], header[9]]);
            let method_raw = u16::from_le_bytes([header[10], header[11]]);
            let compression_method = CompressionMethod::from_u16(method_raw);
            let mod_time = u16::from_le_bytes([header[12], header[13]]);
            let _ = mod_time;
            let crc32 = u32::from_le_bytes([header[16], header[17], header[18], header[19]]);
            let mut comp_size =
                u32::from_le_bytes([header[20], header[21], header[22], header[23]]) as u64;
            let mut uncomp_size =
                u32::from_le_bytes([header[24], header[25], header[26], header[27]]) as u64;
            let name_len = u16::from_le_bytes([header[28], header[29]]) as usize;
            let extra_len = u16::from_le_bytes([header[30], header[31]]) as usize;
            let comment_len = u16::from_le_bytes([header[32], header[33]]) as usize;
            let external_attrs =
                u32::from_le_bytes([header[38], header[39], header[40], header[41]]);
            let mut local_header_offset =
                u32::from_le_bytes([header[42], header[43], header[44], header[45]]) as u64;

            // Read variable length data
            let mut name_buf = vec![0u8; name_len];
            reader.read_exact(&mut name_buf)?;
            let name = String::from_utf8(name_buf)
                .map_err(|_| anyhow!("Non-UTF-8 entry name at index {}", idx))?;

            let mut extra_buf = vec![0u8; extra_len];
            reader.read_exact(&mut extra_buf)?;

            // Skip comment without heap allocation
            if comment_len > 0 {
                reader.seek(SeekFrom::Current(comment_len as i64))?;
            }

            // Parse Zip64 Extra Field (Tag 0x0001) if present
            let (need_uncomp64, need_comp64, need_off64) = (
                uncomp_size == 0xFFFF_FFFF,
                comp_size == 0xFFFF_FFFF,
                local_header_offset == 0xFFFF_FFFF,
            );
            let (got_uncomp64, got_comp64, got_off64) = Self::parse_zip64_extra(
                &extra_buf,
                &mut uncomp_size,
                &mut comp_size,
                &mut local_header_offset,
            );
            if (need_uncomp64 && !got_uncomp64)
                || (need_comp64 && !got_comp64)
                || (need_off64 && !got_off64)
            {
                bail!(
                    "Corrupt Zip64 entry '{}': missing required 64-bit field in extra tag 0x0001 (uncomp={}, comp={}, offset={})",
                    name,
                    got_uncomp64,
                    got_comp64,
                    got_off64
                );
            }

            let is_dir = name.ends_with('/') || (external_attrs & 0x10 != 0);
            let upper_mode = external_attrs >> 16;
            let unix_mode = (upper_mode != 0).then_some(upper_mode);
            // Unix file mode symlink test: S_IFLNK is 0o120000
            let is_symlink = (upper_mode & 0o170000) == 0o120000;
            let is_encrypted = (gp_flags & (1 << 0)) != 0;
            // Parse WinZip AES extra field (0x9901) if present so AE-2 disables CRC-32 checks
            // (AE-2 mandates a zero CRC field and authenticates via HMAC-SHA1-80 instead).
            let aes_info = if method_raw == super::entry::WINZIP_AES_METHOD {
                WinZipAesInfo::parse_from_extra(&extra_buf)?
            } else {
                None
            };
            let has_crc32 =
                !matches!(aes_info, Some(info) if info.version == WinZipAesVersion::Ae2);

            entries.push(ZipEntryMetadata {
                index: idx as usize,
                name,
                compressed_size: comp_size,
                uncompressed_size: uncomp_size,
                compression_method,
                crc32,
                local_header_offset,
                data_offset: 0, // Resolved in step 4
                is_dir,
                is_symlink,
                external_attributes: external_attrs,
                general_purpose_flags: gp_flags,
                state: EntryState::Pending,
                is_encrypted,
                has_crc32,
                is_solid_continuation: false,
                is_split: false,
                unix_mode,
                reclaimable: !is_encrypted,
                symlink_target: None,
                blake2sp: None,
                header_end_offset: None,
                reclaim_ceiling_offset: None,
            });
        }

        Ok(entries)
    }

    fn parse_zip64_extra(
        extra_buf: &[u8],
        uncomp_size: &mut u64,
        comp_size: &mut u64,
        local_header_offset: &mut u64,
    ) -> (bool, bool, bool) {
        let mut got_uncomp = false;
        let mut got_comp = false;
        let mut got_offset = false;
        let mut pos = 0;
        while pos + 4 <= extra_buf.len() {
            let tag = u16::from_le_bytes([extra_buf[pos], extra_buf[pos + 1]]);
            let block_size = u16::from_le_bytes([extra_buf[pos + 2], extra_buf[pos + 3]]) as usize;
            pos += 4;

            if pos + block_size > extra_buf.len() {
                break;
            }

            if tag == 0x0001 {
                let mut data_pos = pos;
                let end = pos + block_size;

                if *uncomp_size == 0xFFFF_FFFF && data_pos + 8 <= end {
                    *uncomp_size = u64::from_le_bytes([
                        extra_buf[data_pos],
                        extra_buf[data_pos + 1],
                        extra_buf[data_pos + 2],
                        extra_buf[data_pos + 3],
                        extra_buf[data_pos + 4],
                        extra_buf[data_pos + 5],
                        extra_buf[data_pos + 6],
                        extra_buf[data_pos + 7],
                    ]);
                    data_pos += 8;
                    got_uncomp = true;
                }

                if *comp_size == 0xFFFF_FFFF && data_pos + 8 <= end {
                    *comp_size = u64::from_le_bytes([
                        extra_buf[data_pos],
                        extra_buf[data_pos + 1],
                        extra_buf[data_pos + 2],
                        extra_buf[data_pos + 3],
                        extra_buf[data_pos + 4],
                        extra_buf[data_pos + 5],
                        extra_buf[data_pos + 6],
                        extra_buf[data_pos + 7],
                    ]);
                    data_pos += 8;
                    got_comp = true;
                }

                if *local_header_offset == 0xFFFF_FFFF && data_pos + 8 <= end {
                    *local_header_offset = u64::from_le_bytes([
                        extra_buf[data_pos],
                        extra_buf[data_pos + 1],
                        extra_buf[data_pos + 2],
                        extra_buf[data_pos + 3],
                        extra_buf[data_pos + 4],
                        extra_buf[data_pos + 5],
                        extra_buf[data_pos + 6],
                        extra_buf[data_pos + 7],
                    ]);
                    got_offset = true;
                }
            }

            pos += block_size;
        }
        (got_uncomp, got_comp, got_offset)
    }

    /// Resolves the exact data offset by inspecting the Local File Header at `local_header_offset`.
    /// Data begins immediately after: 30 bytes + local_file_name_len + local_extra_field_len.
    pub fn resolve_data_offset(file: &mut File, local_header_offset: u64) -> Result<u64> {
        file.seek(SeekFrom::Start(local_header_offset))?;
        let mut header = [0u8; 30];
        file.read_exact(&mut header).with_context(|| {
            format!(
                "Failed to read Local File Header at offset {}",
                local_header_offset
            )
        })?;

        let sig = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
        if sig != SIGNATURE_LOCAL_FILE_HEADER {
            bail!(
                "Invalid Local File Header signature at offset {}: 0x{:08X}",
                local_header_offset,
                sig
            );
        }

        let name_len = u16::from_le_bytes([header[26], header[27]]) as u64;
        let extra_len = u16::from_le_bytes([header[28], header[29]]) as u64;

        local_header_offset
            .checked_add(30)
            .and_then(|v| v.checked_add(name_len))
            .and_then(|v| v.checked_add(extra_len))
            .ok_or_else(|| {
                anyhow!(
                    "Local File Header data offset overflows u64 at offset {}",
                    local_header_offset
                )
            })
    }

    /// Reads the Local File Header for `entry` and returns its encryption scheme
    /// (including WinZip AES `0x9901` details or ZipCrypto check byte).
    pub fn inspect_entry_encryption(
        file: &mut File,
        entry: &ArchiveEntryMetadata,
    ) -> Result<ZipEncryptionInfo> {
        if !entry.is_encrypted() {
            return Ok(ZipEncryptionInfo::None);
        }

        file.seek(SeekFrom::Start(entry.local_header_offset))?;
        let mut header = [0u8; 30];
        file.read_exact(&mut header).with_context(|| {
            format!(
                "Failed to read Local File Header for '{}' at offset {}",
                entry.name, entry.local_header_offset
            )
        })?;

        let sig = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
        if sig != SIGNATURE_LOCAL_FILE_HEADER {
            bail!(
                "Invalid Local File Header signature at offset {}: 0x{:08X}",
                entry.local_header_offset,
                sig
            );
        }

        let mod_time = u16::from_le_bytes([header[10], header[11]]);
        let name_len = u16::from_le_bytes([header[26], header[27]]) as u64;
        let extra_len = u16::from_le_bytes([header[28], header[29]]) as usize;

        if entry.is_winzip_aes() {
            file.seek(SeekFrom::Current(name_len as i64))?;
            let mut extra_buf = vec![0u8; extra_len];
            file.read_exact(&mut extra_buf)?;
            let info = WinZipAesInfo::parse_from_extra(&extra_buf)?.ok_or_else(|| {
                anyhow!(
                    "Encrypted ZIP entry '{}' declares method 99 but is missing extra field 0x9901",
                    entry.name
                )
            })?;
            Ok(ZipEncryptionInfo::WinZipAes(info))
        } else {
            let check_byte = if entry.has_data_descriptor() {
                (mod_time >> 8) as u8
            } else {
                (entry.crc32 >> 24) as u8
            };
            Ok(ZipEncryptionInfo::ZipCrypto { check_byte })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn test_empty_or_tiny_file_fails_cleanly() {
        let mut tmp = NamedTempFile::new().unwrap();
        tmp.write_all(b"not a zip").unwrap();
        tmp.flush().unwrap();

        let result = ZipInspector::inspect(tmp.path());
        assert!(result.is_err());
    }

    #[test]
    fn test_zip64_missing_extra_field_rejected() {
        let mut uncomp = 0xFFFF_FFFFu64;
        let mut comp = 0xFFFF_FFFFu64;
        let mut off = 0u64;
        let (got_u, got_c, got_o) =
            ZipInspector::parse_zip64_extra(&[], &mut uncomp, &mut comp, &mut off);
        assert!(!got_u && !got_c && !got_o);
        assert_eq!(uncomp, 0xFFFF_FFFF);
        assert_eq!(comp, 0xFFFF_FFFF);

        // Valid Zip64 extra field with uncomp + comp
        let mut extra = Vec::new();
        extra.extend_from_slice(&0x0001u16.to_le_bytes());
        extra.extend_from_slice(&16u16.to_le_bytes());
        extra.extend_from_slice(&(5_000_000_000u64).to_le_bytes());
        extra.extend_from_slice(&(4_000_000_000u64).to_le_bytes());
        let (got_u, got_c, got_o) =
            ZipInspector::parse_zip64_extra(&extra, &mut uncomp, &mut comp, &mut off);
        assert!(got_u && got_c && !got_o);
        assert_eq!(uncomp, 5_000_000_000);
        assert_eq!(comp, 4_000_000_000);
    }

    #[test]
    fn test_entry_flags_and_zstd_method() {
        assert_eq!(CompressionMethod::from_u16(93), CompressionMethod::Zstd);
        assert_eq!(CompressionMethod::Zstd.as_str(), "Zstd");

        let e = ZipEntryMetadata {
            index: 0,
            name: "enc.bin".to_string(),
            compressed_size: 10,
            uncompressed_size: 10,
            compression_method: CompressionMethod::Zstd,
            crc32: 0,
            local_header_offset: 0,
            data_offset: 30,
            is_dir: false,
            is_symlink: false,
            external_attributes: 0,
            general_purpose_flags: 0x0009,
            state: EntryState::Pending,
            is_encrypted: true,
            has_crc32: true,
            is_solid_continuation: false,
            is_split: false,
            unix_mode: None,
            reclaimable: false,
            symlink_target: None,
            blake2sp: None,
            header_end_offset: Some(30),
            reclaim_ceiling_offset: Some(40),
        };
        assert!(e.is_encrypted());
        assert!(e.has_data_descriptor());
        assert_eq!(e.checked_data_end_offset(), Some(40));
    }
}
