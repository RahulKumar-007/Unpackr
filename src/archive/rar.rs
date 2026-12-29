//! Pure-Rust RAR4/RAR5 archive inspector, block-header scanner, and streaming extractor.
//!
//! Backed by `rars` (Apache-2.0, zero C/C++ deps, zero UnRAR license restriction) paired
//! with an independent read-only RAR4/RAR5 block-header scanner that verifies header CRCs,
//! `vint` lengths, block boundaries, `HFL_DATA`, `MHFL_SOLID`, `QO`/`RR`/service/end blocks,
//! and cross-checks every file entry's byte offsets against `rars` before allowing in-place
//! entry-level hole punching.
//!
//! Intra-entry `--stream-reclaim` is supported exclusively for verified non-solid,
//! single-volume, unencrypted, non-split RAR5 entries: `m0` (stored) streams directly
//! from disk with byte-exact progress, while `m1..=m5` use `rars::codec::rar50::Unpack50Decoder`
//! serially (`with_decode_workers(0)`) with per-compressed-block monotonic progress.
//! `rars` never writes destination paths directly to disk; all extraction streams into
//! caller-owned `Write` sinks.

use anyhow::{anyhow, bail, Context, Result};
use crc32fast::Hasher as Crc32Hasher;
use rars::codec::rar50::{DecodedChunk, StreamDecodeError, Unpack50Decoder};
use rars::{
    Archive as RarsArchive, ArchiveFamily, ArchiveMemberDetail, ArchiveMemberHash,
    ArchiveReadOptions, ArchiveReader, Error as RarsError, ExtractionDecision,
    ExtractionErrorAction, ExtractionOutcome, ReadCancellation,
};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use super::entry::{ArchiveEntryMetadata, CompressionMethod, EntryState};
use super::format::{ArchiveFormat, RAR4_SIGNATURE, RAR5_SIGNATURE};
use super::identity::{compute_archive_identity, compute_multivolume_identity};
use super::zip::{ArchiveInspection, ZipInspector};

const MAX_VOLUMES: usize = 10_000;
const MAX_RAR5_HEADER_BYTES: u64 = 16 * 1024 * 1024;

// RAR5 header types.
const RAR5_HDR_MAIN: u64 = 1;
const RAR5_HDR_FILE: u64 = 2;
const RAR5_HDR_SERVICE: u64 = 3;
const RAR5_HDR_CRYPT: u64 = 4;
const RAR5_HDR_END: u64 = 5;

// RAR5 common header flags.
const RAR5_HFL_EXTRA: u64 = 0x0001;
const RAR5_HFL_DATA: u64 = 0x0002;
const RAR5_HFL_SPLIT_BEFORE: u64 = 0x0008;
const RAR5_HFL_SPLIT_AFTER: u64 = 0x0010;

// RAR5 main archive header flags.
const RAR5_MHFL_VOLUME: u64 = 0x0001;
const RAR5_MHFL_SOLID: u64 = 0x0004;

// RAR5 file extra record type for encryption.
const RAR5_FHEXTRA_CRYPT: u64 = 0x01;

// RAR4 (1.5–4.x) block header types.
const RAR4_HDR_MAIN: u8 = 0x73;
const RAR4_HDR_FILE: u8 = 0x74;
const RAR4_HDR_SUB: u8 = 0x77;
const RAR4_HDR_PROTECT: u8 = 0x78;
const RAR4_HDR_NEWSUB: u8 = 0x7A;
const RAR4_HDR_END: u8 = 0x7B;

// RAR4 header flags.
const RAR4_MHD_VOLUME: u16 = 0x0001;
const RAR4_MHD_SOLID: u16 = 0x0008;
const RAR4_MHD_PASSWORD: u16 = 0x0080;

const RAR4_LHD_SPLIT_BEFORE: u16 = 0x0001;
const RAR4_LHD_SPLIT_AFTER: u16 = 0x0002;
const RAR4_LHD_PASSWORD: u16 = 0x0004;
const RAR4_LHD_SOLID: u16 = 0x0010;
const RAR4_LHD_LARGE: u16 = 0x0100;
const RAR4_LONG_BLOCK: u16 = 0x8000;

/// Verified layout of a single RAR4/RAR5 file block discovered by our independent scanner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ScannedFileBlock {
    pub block_start: u64,
    pub header_end: u64,
    pub data_offset: u64,
    pub data_size: u64,
    pub data_end: u64,
    /// Start offset of the immediately following block (or `file_size` if last block).
    pub next_block_start: u64,
    pub is_encrypted: bool,
    pub is_solid: bool,
    pub is_split: bool,
}

/// Output of the read-only RAR4/RAR5 block-header scanner.
#[derive(Debug, Clone)]
pub(crate) struct ScannedLayout {
    pub verified: bool,
    pub reason: Option<String>,
    pub is_solid: bool,
    pub is_multi_volume: bool,
    pub has_encrypted_headers: bool,
    pub has_encrypted_entries: bool,
    pub file_blocks: Vec<ScannedFileBlock>,
    /// Start offset of the first trailing non-file block (service/`QO`/`RR`/end) after
    /// the last file payload, or `file_size` when none is present.
    pub reclaim_ceiling_offset: u64,
    pub end_block_offset: Option<u64>,
}

impl ScannedLayout {
    fn unverified(file_size: u64, reason: impl Into<String>) -> Self {
        Self {
            verified: false,
            reason: Some(reason.into()),
            is_solid: false,
            is_multi_volume: false,
            has_encrypted_headers: false,
            has_encrypted_entries: false,
            file_blocks: Vec::new(),
            reclaim_ceiling_offset: file_size,
            end_block_offset: None,
        }
    }
}

/// Reads an unsigned RAR5 variable-length integer (`vint`, little-endian 7-bit groups).
fn read_vint<R: Read>(reader: &mut R) -> Result<(u64, Vec<u8>)> {
    let mut value = 0u64;
    let mut shift = 0u32;
    let mut raw = Vec::with_capacity(10);

    for _ in 0..10 {
        let mut byte = [0u8; 1];
        reader
            .read_exact(&mut byte)
            .context("Unexpected EOF reading RAR5 vint")?;
        let b = byte[0];
        raw.push(b);

        if shift == 63 && (b & 0x7F) > 1 {
            bail!("RAR5 vint overflows u64");
        }
        value |= ((b & 0x7F) as u64) << shift;

        if (b & 0x80) == 0 {
            return Ok((value, raw));
        }
        shift += 7;
    }

    bail!("RAR5 vint exceeds 10 bytes")
}

/// Reads an unsigned RAR5 vint from an in-memory slice, advancing `pos`.
fn read_vint_slice(buf: &[u8], pos: &mut usize) -> Result<u64> {
    let mut value = 0u64;
    let mut shift = 0u32;

    for _ in 0..10 {
        if *pos >= buf.len() {
            bail!("Unexpected EOF reading RAR5 vint in header body");
        }
        let b = buf[*pos];
        *pos += 1;

        if shift == 63 && (b & 0x7F) > 1 {
            bail!("RAR5 vint overflows u64");
        }
        value |= ((b & 0x7F) as u64) << shift;

        if (b & 0x80) == 0 {
            return Ok(value);
        }
        shift += 7;
    }

    bail!("RAR5 vint exceeds 10 bytes")
}

/// Checks whether a RAR5 file header's extra area contains an encryption record (`0x01`).
fn rar5_extra_has_encryption(extra: &[u8]) -> Result<bool> {
    let mut pos = 0usize;
    while pos < extra.len() {
        let rec_size = read_vint_slice(extra, &mut pos)?;
        let rec_size_usize =
            usize::try_from(rec_size).context("RAR5 extra record size overflows usize")?;
        let rec_end = pos
            .checked_add(rec_size_usize)
            .ok_or_else(|| anyhow!("RAR5 extra record overflows buffer"))?;
        if rec_end > extra.len() {
            bail!("RAR5 extra record exceeds extra area bounds");
        }
        let mut rec_pos = pos;
        let rec_type = read_vint_slice(extra, &mut rec_pos)?;
        if rec_type == RAR5_FHEXTRA_CRYPT {
            return Ok(true);
        }
        pos = rec_end;
    }
    Ok(false)
}

/// Independent read-only RAR5 block-header scanner starting at `sig_offset`.
pub(crate) fn scan_rar5_blocks(path: &Path, sig_offset: u64) -> Result<ScannedLayout> {
    let mut file =
        File::open(path).with_context(|| format!("Failed to open RAR5 archive at {:?}", path))?;
    let file_size = file.metadata()?.len();

    let Some(first_block) = sig_offset.checked_add(RAR5_SIGNATURE.len() as u64) else {
        return Ok(ScannedLayout::unverified(
            file_size,
            "RAR5 signature offset overflows u64",
        ));
    };
    if first_block > file_size {
        return Ok(ScannedLayout::unverified(
            file_size,
            "RAR5 archive truncated before first block header",
        ));
    }

    file.seek(SeekFrom::Start(sig_offset))?;
    let mut sig_buf = [0u8; 8];
    file.read_exact(&mut sig_buf)?;
    if &sig_buf != RAR5_SIGNATURE {
        return Ok(ScannedLayout::unverified(
            file_size,
            "RAR5 signature mismatch during header scan",
        ));
    }

    let mut pos = first_block;
    let mut is_solid = false;
    let mut is_multi_volume = false;
    let has_encrypted_headers = false;
    let mut has_encrypted_entries = false;
    let mut file_blocks: Vec<ScannedFileBlock> = Vec::new();
    let mut trailing_block_starts: Vec<(u64, u64)> = Vec::new(); // (block_start, is_after_file_idx)
    let mut end_block_offset = None;
    let mut saw_end = false;

    while pos < file_size {
        let block_start = pos;
        if file_size - pos < 5 {
            return Ok(ScannedLayout::unverified(
                file_size,
                format!("Truncated RAR5 block header at offset {}", block_start),
            ));
        }

        file.seek(SeekFrom::Start(pos))?;
        let mut crc_buf = [0u8; 4];
        file.read_exact(&mut crc_buf)?;
        let expected_crc = u32::from_le_bytes(crc_buf);

        let (header_size, size_raw) = match read_vint(&mut file) {
            Ok(v) => v,
            Err(e) => {
                return Ok(ScannedLayout::unverified(
                    file_size,
                    format!("Invalid RAR5 header size at offset {}: {}", block_start, e),
                ))
            }
        };

        if header_size == 0 || header_size > MAX_RAR5_HEADER_BYTES {
            return Ok(ScannedLayout::unverified(
                file_size,
                format!(
                    "Suspicious RAR5 header size {} at offset {}",
                    header_size, block_start
                ),
            ));
        }

        let body_start = match block_start
            .checked_add(4)
            .and_then(|v| v.checked_add(size_raw.len() as u64))
        {
            Some(v) => v,
            None => {
                return Ok(ScannedLayout::unverified(
                    file_size,
                    "RAR5 header offset overflow",
                ))
            }
        };
        let header_end = match body_start.checked_add(header_size) {
            Some(v) if v <= file_size => v,
            _ => {
                return Ok(ScannedLayout::unverified(
                    file_size,
                    format!("RAR5 header at offset {} exceeds file size", block_start),
                ))
            }
        };

        let mut body = vec![0u8; header_size as usize];
        if let Err(e) = file.read_exact(&mut body) {
            return Ok(ScannedLayout::unverified(
                file_size,
                format!("Failed reading RAR5 header at {}: {}", block_start, e),
            ));
        }

        let mut hasher = Crc32Hasher::new();
        hasher.update(&size_raw);
        hasher.update(&body);
        let computed_crc = hasher.finalize();
        if computed_crc != expected_crc {
            return Ok(ScannedLayout::unverified(
                file_size,
                format!(
                    "RAR5 header CRC mismatch at offset {} (expected 0x{:08X}, got 0x{:08X})",
                    block_start, expected_crc, computed_crc
                ),
            ));
        }

        let mut bp = 0usize;
        let header_type = match read_vint_slice(&body, &mut bp) {
            Ok(v) => v,
            Err(e) => {
                return Ok(ScannedLayout::unverified(
                    file_size,
                    format!("Invalid RAR5 header type at {}: {}", block_start, e),
                ))
            }
        };
        let header_flags = match read_vint_slice(&body, &mut bp) {
            Ok(v) => v,
            Err(e) => {
                return Ok(ScannedLayout::unverified(
                    file_size,
                    format!("Invalid RAR5 header flags at {}: {}", block_start, e),
                ))
            }
        };

        let extra_size = if (header_flags & RAR5_HFL_EXTRA) != 0 {
            match read_vint_slice(&body, &mut bp) {
                Ok(v) => v,
                Err(e) => {
                    return Ok(ScannedLayout::unverified(
                        file_size,
                        format!("Invalid RAR5 extra area size at {}: {}", block_start, e),
                    ))
                }
            }
        } else {
            0
        };

        let data_size = if (header_flags & RAR5_HFL_DATA) != 0 {
            match read_vint_slice(&body, &mut bp) {
                Ok(v) => v,
                Err(e) => {
                    return Ok(ScannedLayout::unverified(
                        file_size,
                        format!("Invalid RAR5 data size at {}: {}", block_start, e),
                    ))
                }
            }
        } else {
            0
        };

        let data_end = match header_end.checked_add(data_size) {
            Some(v) if v <= file_size => v,
            _ => {
                return Ok(ScannedLayout::unverified(
                    file_size,
                    format!(
                        "RAR5 block data at offset {} extends past EOF (data_end > {})",
                        block_start, file_size
                    ),
                ))
            }
        };

        let extra_len = match usize::try_from(extra_size) {
            Ok(v) if v <= body.len() => v,
            _ => {
                return Ok(ScannedLayout::unverified(
                    file_size,
                    format!(
                        "RAR5 extra area size {} exceeds header body at offset {}",
                        extra_size, block_start
                    ),
                ))
            }
        };
        let extra_start = body.len() - extra_len;
        let extra_area = &body[extra_start..];
        if bp > extra_start {
            return Ok(ScannedLayout::unverified(
                file_size,
                format!("RAR5 extra area overlaps fixed header at {}", block_start),
            ));
        }

        let is_split = (header_flags & (RAR5_HFL_SPLIT_BEFORE | RAR5_HFL_SPLIT_AFTER)) != 0;

        match header_type {
            RAR5_HDR_CRYPT => {
                return Ok(ScannedLayout {
                    verified: false,
                    reason: Some("Archive has encrypted headers (-hp)".to_string()),
                    is_solid,
                    is_multi_volume,
                    has_encrypted_headers: true,
                    has_encrypted_entries: true,
                    file_blocks,
                    reclaim_ceiling_offset: file_size,
                    end_block_offset: None,
                });
            }
            RAR5_HDR_MAIN => {
                let archive_flags = match read_vint_slice(&body[..extra_start], &mut bp) {
                    Ok(v) => v,
                    Err(e) => {
                        return Ok(ScannedLayout::unverified(
                            file_size,
                            format!("Invalid RAR5 main header flags at {}: {}", block_start, e),
                        ))
                    }
                };
                if (archive_flags & RAR5_MHFL_VOLUME) != 0 {
                    is_multi_volume = true;
                }
                if (archive_flags & RAR5_MHFL_SOLID) != 0 {
                    is_solid = true;
                }
            }
            RAR5_HDR_FILE => {
                let file_flags = match read_vint_slice(&body[..extra_start], &mut bp) {
                    Ok(v) => v,
                    Err(e) => {
                        return Ok(ScannedLayout::unverified(
                            file_size,
                            format!("Invalid RAR5 file flags at {}: {}", block_start, e),
                        ))
                    }
                };
                let _unpacked_size = match read_vint_slice(&body[..extra_start], &mut bp) {
                    Ok(v) => v,
                    Err(e) => {
                        return Ok(ScannedLayout::unverified(
                            file_size,
                            format!("Invalid RAR5 unpacked size at {}: {}", block_start, e),
                        ))
                    }
                };
                let _attrs = match read_vint_slice(&body[..extra_start], &mut bp) {
                    Ok(v) => v,
                    Err(e) => {
                        return Ok(ScannedLayout::unverified(
                            file_size,
                            format!("Invalid RAR5 file attrs at {}: {}", block_start, e),
                        ))
                    }
                };
                // Skip optional mtime (0x0002) and crc32 (0x0004).
                if (file_flags & 0x0002) != 0 {
                    if bp + 4 > extra_start {
                        return Ok(ScannedLayout::unverified(
                            file_size,
                            format!("Truncated RAR5 mtime at {}", block_start),
                        ));
                    }
                    bp += 4;
                }
                if (file_flags & 0x0004) != 0 {
                    if bp + 4 > extra_start {
                        return Ok(ScannedLayout::unverified(
                            file_size,
                            format!("Truncated RAR5 crc32 at {}", block_start),
                        ));
                    }
                    bp += 4;
                }
                let comp_info = match read_vint_slice(&body[..extra_start], &mut bp) {
                    Ok(v) => v,
                    Err(e) => {
                        return Ok(ScannedLayout::unverified(
                            file_size,
                            format!("Invalid RAR5 compression info at {}: {}", block_start, e),
                        ))
                    }
                };
                let entry_solid = (comp_info & 0x40) != 0;
                if entry_solid {
                    is_solid = true;
                }

                let entry_encrypted = match rar5_extra_has_encryption(extra_area) {
                    Ok(v) => v,
                    Err(e) => {
                        return Ok(ScannedLayout::unverified(
                            file_size,
                            format!("Invalid RAR5 file extra area at {}: {}", block_start, e),
                        ))
                    }
                };
                if entry_encrypted {
                    has_encrypted_entries = true;
                }

                file_blocks.push(ScannedFileBlock {
                    block_start,
                    header_end,
                    data_offset: header_end,
                    data_size,
                    data_end,
                    next_block_start: data_end,
                    is_encrypted: entry_encrypted,
                    is_solid: entry_solid,
                    is_split,
                });
            }
            RAR5_HDR_SERVICE => {
                // QO (Quick Open), RR (Recovery Record), CMT (Comment), etc.
                // Never reclaim service blocks; track start offset so ceiling preserves them.
                trailing_block_starts.push((block_start, file_blocks.len() as u64));
            }
            RAR5_HDR_END => {
                end_block_offset = Some(block_start);
                trailing_block_starts.push((block_start, file_blocks.len() as u64));
                saw_end = true;
                break;
            }
            _ => {
                trailing_block_starts.push((block_start, file_blocks.len() as u64));
            }
        }

        pos = data_end;
    }

    let last_file_count = file_blocks.len() as u64;
    let reclaim_ceiling_offset = trailing_block_starts
        .iter()
        .filter(|&&(_, idx)| idx == last_file_count)
        .map(|&(start, _)| start)
        .min()
        .or(end_block_offset)
        .unwrap_or(file_size);

    let verified = saw_end;
    let reason = if !verified {
        Some("RAR5 archive ended without a valid end block".to_string())
    } else if has_encrypted_headers {
        Some("Archive has encrypted headers (-hp)".to_string())
    } else {
        None
    };

    Ok(ScannedLayout {
        verified,
        reason,
        is_solid,
        is_multi_volume,
        has_encrypted_headers,
        has_encrypted_entries,
        file_blocks,
        reclaim_ceiling_offset,
        end_block_offset,
    })
}

/// Independent read-only RAR4 (RAR 1.5–4.x) block-header scanner starting at `sig_offset`.
pub(crate) fn scan_rar4_blocks(path: &Path, sig_offset: u64) -> Result<ScannedLayout> {
    let mut file =
        File::open(path).with_context(|| format!("Failed to open RAR4 archive at {:?}", path))?;
    let file_size = file.metadata()?.len();

    let Some(first_block) = sig_offset.checked_add(RAR4_SIGNATURE.len() as u64) else {
        return Ok(ScannedLayout::unverified(
            file_size,
            "RAR4 signature offset overflows u64",
        ));
    };
    if first_block > file_size {
        return Ok(ScannedLayout::unverified(
            file_size,
            "RAR4 archive truncated before first block header",
        ));
    }

    file.seek(SeekFrom::Start(sig_offset))?;
    let mut sig_buf = [0u8; 7];
    file.read_exact(&mut sig_buf)?;
    if &sig_buf != RAR4_SIGNATURE {
        return Ok(ScannedLayout::unverified(
            file_size,
            "RAR4 signature mismatch during header scan",
        ));
    }

    let mut pos = first_block;
    let mut is_solid = false;
    let mut is_multi_volume = false;
    let has_encrypted_headers = false;
    let mut has_encrypted_entries = false;
    let mut file_blocks: Vec<ScannedFileBlock> = Vec::new();
    let mut trailing_block_starts: Vec<(u64, u64)> = Vec::new();
    let mut end_block_offset = None;
    let mut saw_end = false;

    while pos < file_size {
        let block_start = pos;
        if file_size - pos < 7 {
            return Ok(ScannedLayout::unverified(
                file_size,
                format!("Truncated RAR4 block header at offset {}", block_start),
            ));
        }

        file.seek(SeekFrom::Start(pos))?;
        let mut base = [0u8; 7];
        file.read_exact(&mut base)?;

        let head_crc = u16::from_le_bytes([base[0], base[1]]);
        let head_type = base[2];
        let head_flags = u16::from_le_bytes([base[3], base[4]]);
        let head_size = u16::from_le_bytes([base[5], base[6]]) as u64;

        if head_size < 7 {
            return Ok(ScannedLayout::unverified(
                file_size,
                format!(
                    "Invalid RAR4 head_size {} at offset {}",
                    head_size, block_start
                ),
            ));
        }
        let header_end = match block_start.checked_add(head_size) {
            Some(v) if v <= file_size => v,
            _ => {
                return Ok(ScannedLayout::unverified(
                    file_size,
                    format!("RAR4 header at offset {} exceeds file size", block_start),
                ))
            }
        };

        let mut rest = vec![0u8; (head_size - 7) as usize];
        if !rest.is_empty() {
            file.read_exact(&mut rest)?;
        }

        let mut hasher = Crc32Hasher::new();
        hasher.update(&base[2..]);
        hasher.update(&rest);
        let computed_crc = (hasher.finalize() & 0xFFFF) as u16;
        if computed_crc != head_crc {
            return Ok(ScannedLayout::unverified(
                file_size,
                format!(
                    "RAR4 header CRC mismatch at offset {} (expected 0x{:04X}, got 0x{:04X})",
                    block_start, head_crc, computed_crc
                ),
            ));
        }

        let has_add_size = (head_flags & RAR4_LONG_BLOCK) != 0
            || matches!(
                head_type,
                RAR4_HDR_FILE | RAR4_HDR_NEWSUB | RAR4_HDR_PROTECT | RAR4_HDR_SUB
            );
        let mut data_size = if has_add_size {
            if rest.len() < 4 {
                return Ok(ScannedLayout::unverified(
                    file_size,
                    format!(
                        "RAR4 block at offset {} missing add_size field",
                        block_start
                    ),
                ));
            }
            u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]) as u64
        } else {
            0
        };

        if head_type == RAR4_HDR_FILE && (head_flags & RAR4_LHD_LARGE) != 0 {
            // Fixed FILE_HEAD is 32 bytes (25 bytes after the 7-byte base header),
            // followed immediately by HIGH_PACK_SIZE (u32 LE) and HIGH_UNP_SIZE (u32 LE).
            if rest.len() < 29 {
                return Ok(ScannedLayout::unverified(
                    file_size,
                    format!("RAR4 LARGE file header truncated at offset {}", block_start),
                ));
            }
            let high_pack = u32::from_le_bytes([rest[25], rest[26], rest[27], rest[28]]) as u64;
            data_size |= high_pack << 32;
        }

        let data_end = match header_end.checked_add(data_size) {
            Some(v) if v <= file_size => v,
            _ => {
                return Ok(ScannedLayout::unverified(
                    file_size,
                    format!(
                        "RAR4 block data at offset {} extends past EOF (data_end > {})",
                        block_start, file_size
                    ),
                ))
            }
        };

        match head_type {
            RAR4_HDR_MAIN => {
                if (head_flags & RAR4_MHD_VOLUME) != 0 {
                    is_multi_volume = true;
                }
                if (head_flags & RAR4_MHD_SOLID) != 0 {
                    is_solid = true;
                }
                if (head_flags & RAR4_MHD_PASSWORD) != 0 {
                    return Ok(ScannedLayout {
                        verified: false,
                        reason: Some("Archive has encrypted headers (-hp)".to_string()),
                        is_solid,
                        is_multi_volume,
                        has_encrypted_headers: true,
                        has_encrypted_entries: true,
                        file_blocks,
                        reclaim_ceiling_offset: file_size,
                        end_block_offset: None,
                    });
                }
            }
            RAR4_HDR_FILE => {
                let entry_solid = (head_flags & RAR4_LHD_SOLID) != 0;
                let entry_encrypted = (head_flags & RAR4_LHD_PASSWORD) != 0;
                let entry_split =
                    (head_flags & (RAR4_LHD_SPLIT_BEFORE | RAR4_LHD_SPLIT_AFTER)) != 0;
                if entry_solid {
                    is_solid = true;
                }
                if entry_encrypted {
                    has_encrypted_entries = true;
                }
                file_blocks.push(ScannedFileBlock {
                    block_start,
                    header_end,
                    data_offset: header_end,
                    data_size,
                    data_end,
                    next_block_start: data_end,
                    is_encrypted: entry_encrypted,
                    is_solid: entry_solid,
                    is_split: entry_split,
                });
            }
            RAR4_HDR_END => {
                end_block_offset = Some(block_start);
                trailing_block_starts.push((block_start, file_blocks.len() as u64));
                saw_end = true;
                break;
            }
            _ => {
                trailing_block_starts.push((block_start, file_blocks.len() as u64));
            }
        }

        pos = data_end;
    }

    let last_file_count = file_blocks.len() as u64;
    let reclaim_ceiling_offset = trailing_block_starts
        .iter()
        .filter(|&&(_, idx)| idx == last_file_count)
        .map(|&(start, _)| start)
        .min()
        .or(end_block_offset)
        .unwrap_or(file_size);

    let verified = saw_end;
    let reason = if !verified {
        Some("RAR4 archive ended without a valid end block".to_string())
    } else {
        None
    };

    Ok(ScannedLayout {
        verified,
        reason,
        is_solid,
        is_multi_volume,
        has_encrypted_headers,
        has_encrypted_entries,
        file_blocks,
        reclaim_ceiling_offset,
        end_block_offset,
    })
}

/// Maps `rars` errors into clearer contextual errors (notably for `-hp` encrypted headers).
fn map_rars_open_error(err: RarsError, path: &Path) -> anyhow::Error {
    let msg = err.to_string();
    let lower = msg.to_ascii_lowercase();
    if lower.contains("password") || lower.contains("encrypted header") {
        anyhow!(
            "RAR archive {:?} has encrypted headers (-hp); supply a password to inspect or extract: {}",
            path,
            msg
        )
    } else {
        anyhow!("Failed to parse RAR archive {:?}: {}", path, msg)
    }
}

/// Discovers sibling volumes belonging to a multi-volume RAR archive set.
fn discover_volumes(archive: &RarsArchive, first_path: &Path) -> Vec<PathBuf> {
    if !archive.is_volume() {
        return vec![first_path.to_path_buf()];
    }

    // Only enumerate forward when opened on volume 0; otherwise keep the opened path.
    if archive.is_first_volume() != Some(true) {
        return vec![first_path.to_path_buf()];
    }

    let mut volumes = Vec::new();
    for idx in 0..MAX_VOLUMES {
        let Some(candidate) = archive.volume_path(first_path, idx) else {
            break;
        };
        if idx == 0 {
            volumes.push(first_path.to_path_buf());
        } else if candidate.exists() {
            volumes.push(candidate);
        } else {
            break;
        }
    }

    if volumes.is_empty() {
        volumes.push(first_path.to_path_buf());
    }
    volumes
}

/// Normalizes a RAR member's host OS attributes into Info-ZIP `(unix_mode << 16)` format
/// and extracts `unix_mode` when the entry originates from a Unix host OS.
fn normalize_attributes(
    family: ArchiveFamily,
    host_os: Option<u64>,
    file_attr: u64,
) -> (u32, Option<u32>) {
    let is_unix = match family {
        ArchiveFamily::Rar50Plus => host_os == Some(1),
        ArchiveFamily::Rar15To40 => host_os == Some(3),
        _ => false,
    };

    if is_unix {
        let mode = (file_attr & 0xFFFF) as u32;
        (mode << 16, Some(mode))
    } else {
        ((file_attr & 0xFFFF_FFFF) as u32, None)
    }
}

/// Inspector for RAR4 (1.5–4.x) and RAR5 archives.
pub struct RarInspector;

impl RarInspector {
    /// Inspects a RAR archive on disk without decompressing entry payloads.
    pub fn inspect(path: &Path) -> Result<ArchiveInspection> {
        Self::inspect_with_password(path, None)
    }

    /// Inspects a RAR archive on disk, optionally supplying a password for `-hp` headers.
    pub fn inspect_with_password(
        path: &Path,
        password: Option<&[u8]>,
    ) -> Result<ArchiveInspection> {
        let file_size = std::fs::metadata(path)
            .with_context(|| format!("Failed to stat RAR archive {:?}", path))?
            .len();

        let opts = ArchiveReadOptions::with_optional_password(password);
        let archive = ArchiveReader::read_path_with_options(path, opts)
            .map_err(|e| map_rars_open_error(e, path))?;

        let format = match archive.family() {
            ArchiveFamily::Rar15To40 => ArchiveFormat::Rar4,
            ArchiveFamily::Rar50Plus => ArchiveFormat::Rar5,
            other => {
                bail!(
                    "Unsupported RAR archive family {:?} (only RAR4/RAR 1.5–4.x and RAR5 are supported)",
                    other
                )
            }
        };

        let sfx_offset = archive.sfx_offset() as u64;
        let scan = match format {
            ArchiveFormat::Rar5 => scan_rar5_blocks(path, sfx_offset)?,
            ArchiveFormat::Rar4 => scan_rar4_blocks(path, sfx_offset)?,
            _ => unreachable!(),
        };

        let volumes = discover_volumes(&archive, path);
        let is_multi_volume = archive.is_volume() || scan.is_multi_volume || volumes.len() > 1;
        let has_encrypted_headers = archive.has_encrypted_headers() || scan.has_encrypted_headers;

        let identity = if volumes.len() > 1 {
            compute_multivolume_identity(&volumes)?
        } else {
            compute_archive_identity(path)?
        };

        type RarsMemberOffsets = Vec<(Option<u64>, std::ops::Range<u64>)>;

        let legacy_encoding = archive.detect_legacy_name_encoding();
        let mut all_volumes_total_size = file_size;
        let (merged_members, rars_single_offsets): (Vec<rars::ArchiveMember>, RarsMemberOffsets) =
            if volumes.len() > 1 {
                let mut vol_archives = Vec::with_capacity(volumes.len());
                vol_archives.push(archive.clone());
                for vol_path in &volumes[1..] {
                    all_volumes_total_size = all_volumes_total_size.saturating_add(
                        std::fs::metadata(vol_path)
                            .with_context(|| format!("Failed to stat RAR volume {:?}", vol_path))?
                            .len(),
                    );
                    let vol_opts = ArchiveReadOptions::with_optional_password(password);
                    let vol_arch = ArchiveReader::read_path_with_options(vol_path, vol_opts)
                        .map_err(|e| map_rars_open_error(e, vol_path))?;
                    vol_archives.push(vol_arch);
                }
                let merged = rars::volume_members(&vol_archives)
                    .map_err(|e| anyhow!("Failed to merge multi-volume RAR members: {}", e))?;
                let dummy = vec![(None, 0..0); merged.len()];
                (merged, dummy)
            } else {
                let refs: Vec<_> = archive.member_refs().collect();
                let offs = refs
                    .iter()
                    .map(|m| (m.header_offset(), m.packed_range()))
                    .collect();
                let owned = refs.into_iter().map(|m| m.to_owned()).collect();
                (owned, offs)
            };

        let mut entries = Vec::with_capacity(merged_members.len());
        let mut any_solid = archive.has_solid_flag() || scan.is_solid;
        let mut any_encrypted = has_encrypted_headers || scan.has_encrypted_entries;
        let mut any_split = false;

        let mut offsets_verified =
            !is_multi_volume && scan.verified && scan.file_blocks.len() == merged_members.len();
        let mut offset_mismatch_reason: Option<String> = if !scan.verified {
            scan.reason.clone()
        } else if !is_multi_volume && scan.file_blocks.len() != merged_members.len() {
            Some(format!(
                "Block scanner count ({}) does not match rars member count ({})",
                scan.file_blocks.len(),
                merged_members.len()
            ))
        } else {
            None
        };

        for (idx, member) in merged_members.iter().enumerate() {
            let decoded_name = member
                .decoded_name(legacy_encoding)
                .map(|cow| String::from_utf8_lossy(&cow).into_owned())
                .unwrap_or_else(|_| member.meta.name_lossy());

            let (external_attributes, unix_mode) = normalize_attributes(
                member.meta.family,
                member.meta.host_os,
                member.meta.file_attr,
            );

            let (compression_method, blake2sp, symlink_target, is_redir_symlink) =
                match &member.detail {
                    ArchiveMemberDetail::Rar15To40 { method, .. } => (
                        CompressionMethod::from_rar4_method(*method),
                        None,
                        None,
                        false,
                    ),
                    ArchiveMemberDetail::Rar50Plus {
                        compression_info,
                        hash,
                        redirection,
                        ..
                    } => {
                        let method_lvl = ((compression_info >> 7) & 0x07) as u8;
                        let blake = match hash {
                            Some(ArchiveMemberHash::Blake2sp(digest)) => Some(*digest),
                            _ => None,
                        };
                        let (target, redir_sym) = match redirection {
                            Some(r) if r.is_supported() && matches!(r.redirection_type, 1 | 2) => (
                                Some(String::from_utf8_lossy(&r.target_name).into_owned()),
                                true,
                            ),
                            _ => (None, false),
                        };
                        (
                            CompressionMethod::from_rar5_method(method_lvl),
                            blake,
                            target,
                            redir_sym,
                        )
                    }
                    _ => {
                        bail!("Unsupported RAR member detail in RAR4/RAR5 archive")
                    }
                };

            let is_symlink =
                is_redir_symlink || unix_mode.is_some_and(|m| (m & 0o170000) == 0o120000);
            let is_dir = member.meta.is_directory;
            let is_encrypted = member.meta.is_encrypted;
            let is_solid_continuation = member.is_solid();
            let is_split = member.meta.is_split_before || member.meta.is_split_after;

            if is_solid_continuation {
                any_solid = true;
            }
            if is_encrypted {
                any_encrypted = true;
            }
            if is_split {
                any_split = true;
            }

            // RAR5 encrypted members commonly replace the header CRC-32 with a keyed MAC
            // (which `rars` verifies internally during decryption). Do not treat it as a
            // plaintext file CRC-32 for SafeEntrySink or on-disk `verify`; BLAKE3 is recorded
            // for every extracted plaintext file instead.
            let crc_opt = member.crc32();
            let (crc32, has_crc32) = match crc_opt {
                Some(c)
                    if !is_encrypted
                        && !(is_symlink
                            && c == 0
                            && (is_redir_symlink || member.meta.packed_size == 0)) =>
                {
                    (c, true)
                }
                _ => (0, false),
            };

            let (rars_hdr_off, rars_range) = &rars_single_offsets[idx];
            let mut local_header_offset = rars_hdr_off.unwrap_or(0);
            let mut data_offset = rars_range.start;
            let mut header_end_offset = Some(rars_range.start);
            let mut entry_ceiling = None;

            if offsets_verified {
                let sb = &scan.file_blocks[idx];
                if *rars_hdr_off != Some(sb.block_start)
                    || rars_range.start != sb.data_offset
                    || rars_range.end != sb.data_end
                    || member.meta.packed_size != sb.data_size
                    || sb.data_end > scan.reclaim_ceiling_offset
                {
                    offsets_verified = false;
                    offset_mismatch_reason = Some(format!(
                        "Entry '{}' offsets mismatch between header scanner and rars",
                        decoded_name
                    ));
                } else {
                    local_header_offset = sb.block_start;
                    data_offset = sb.data_offset;
                    header_end_offset = Some(sb.header_end);
                    entry_ceiling = Some(sb.next_block_start);
                }
            }

            entries.push(ArchiveEntryMetadata {
                index: idx,
                name: decoded_name,
                compressed_size: member.meta.packed_size,
                uncompressed_size: member.meta.unpacked_size,
                compression_method,
                crc32,
                local_header_offset,
                data_offset,
                is_dir,
                is_symlink,
                external_attributes,
                general_purpose_flags: if is_encrypted { 1 } else { 0 },
                state: EntryState::Pending,
                is_encrypted,
                has_crc32,
                is_solid_continuation,
                is_split,
                unix_mode,
                reclaimable: false, // Set strictly after archive-level safety checks below.
                symlink_target,
                blake2sp,
                header_end_offset,
                reclaim_ceiling_offset: entry_ceiling,
            });
        }

        let has_overlapping_entries =
            !is_multi_volume && ZipInspector::detect_overlapping_entries(&entries);

        let reclaim_blocked_reason = if has_encrypted_headers {
            Some(
                "RAR archive has encrypted headers (-hp); in-place reclamation is disabled"
                    .to_string(),
            )
        } else if is_multi_volume {
            Some("Multi-volume RAR archives cannot be reclaimed in place".to_string())
        } else if any_split {
            Some("RAR archive contains split entries; in-place reclamation is disabled".to_string())
        } else if any_solid {
            Some(
                "Solid RAR archives cannot be reclaimed in place (shared LZ dictionary)"
                    .to_string(),
            )
        } else if any_encrypted {
            Some("Encrypted RAR archives cannot be reclaimed in place".to_string())
        } else if has_overlapping_entries {
            Some("RAR archive contains overlapping entry payloads".to_string())
        } else if !offsets_verified {
            Some(offset_mismatch_reason.unwrap_or_else(|| {
                "RAR payload offsets could not be independently verified".to_string()
            }))
        } else {
            None
        };

        let reclaim_supported = reclaim_blocked_reason.is_none();
        let stream_reclaim_supported = reclaim_supported
            && format == ArchiveFormat::Rar5
            && archive.as_rar50().is_some_and(|r5| {
                r5.files().all(|f| {
                    if f.is_directory() || f.is_redirection() {
                        return true;
                    }
                    f.decoded_compression_info().is_ok_and(|info| {
                        info.method <= 5
                            && usize::try_from(info.dictionary_size).is_ok()
                            && usize::try_from(f.unpacked_size).is_ok()
                    })
                })
            });
        let reclaim_ceiling_offset = if reclaim_supported {
            scan.reclaim_ceiling_offset
        } else {
            scan.end_block_offset
                .or_else(|| archive.end_block_offset())
                .unwrap_or(file_size)
        };
        let reported_file_size = if is_multi_volume {
            all_volumes_total_size
        } else {
            file_size
        };
        let central_directory_size = file_size.saturating_sub(reclaim_ceiling_offset);

        if reclaim_supported {
            for entry in &mut entries {
                entry.reclaimable = !entry.is_encrypted()
                    && !entry.is_split
                    && !entry.is_solid_continuation
                    && !entry.is_dir
                    && !entry.is_symlink
                    && entry.compressed_size > 0
                    && entry.data_end_offset() <= entry.reclaim_ceiling_offset.unwrap_or(0)
                    && entry.data_end_offset() <= reclaim_ceiling_offset;
            }
        }

        let total_uncompressed_size = entries
            .iter()
            .try_fold(0u64, |acc, e| acc.checked_add(e.uncompressed_size))
            .ok_or_else(|| anyhow!("Corrupt RAR archive: total uncompressed size overflows u64"))?;
        let total_compressed_size = entries
            .iter()
            .try_fold(0u64, |acc, e| acc.checked_add(e.compressed_size))
            .ok_or_else(|| anyhow!("Corrupt RAR archive: total compressed size overflows u64"))?;

        Ok(ArchiveInspection {
            path: path.to_path_buf(),
            file_size: reported_file_size,
            identity,
            total_entries: entries.len(),
            total_uncompressed_size,
            total_compressed_size,
            central_directory_offset: reclaim_ceiling_offset,
            central_directory_size,
            is_zip64: false,
            has_overlapping_entries,
            entries,
            format,
            is_solid: any_solid,
            is_multi_volume,
            has_encrypted_headers,
            reclaim_supported,
            stream_reclaim_supported,
            reclaim_blocked_reason,
            volumes,
            reclaim_ceiling_offset: Some(reclaim_ceiling_offset),
        })
    }
}

/// Decision returned by a caller before `rars` decodes a RAR archive entry.
///
/// The caller always owns the destination `Write` sink; `rars` never writes paths
/// directly to disk.
pub enum RarEntryDecision {
    /// Stream this entry's unpacked payload into the caller-owned sink.
    Extract(Box<dyn Write>),
    /// Skip writing this entry (already verified/reclaimed, dir, symlink, or filtered).
    /// On solid archives, `RarArchiveSession` advances the decoder into a discard sink
    /// so subsequent solid entries remain decodable.
    Skip,
    /// Stop the extraction pass early (e.g. pause or cancel).
    Stop,
}

/// Outcome of a streaming RAR extraction pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RarPassOutcome {
    Complete,
    Stopped,
}

/// Outcome of single-entry RAR5 mid-entry streaming extraction (`--stream-reclaim`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RarStreamOutcome {
    /// Entry decoded completely and passed declared integrity checks (CRC-32 / BLAKE2sp).
    Completed {
        bytes_written: u64,
        bytes_consumed: u64,
    },
    /// Entry hit a streaming-decoder limitation (e.g. `FilteredMember`, unsupported hash,
    /// or non-eligible header); caller should fall back to normal `RarArchiveSession`
    /// extraction without mid-entry reclamation.
    Fallback(String),
}

/// Internal `Read` wrapper tracking raw archive bytes consumed strictly monotonically.
struct CountingRead<R: Read> {
    inner: R,
    bytes_read: Arc<AtomicU64>,
    max_bytes: u64,
}

impl<R: Read> Read for CountingRead<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let already = self.bytes_read.load(Ordering::Relaxed);
        let remaining = self.max_bytes.saturating_sub(already);
        if remaining == 0 || buf.is_empty() {
            return Ok(0);
        }
        let allowed = (buf.len() as u64).min(remaining) as usize;
        let n = self.inner.read(&mut buf[..allowed])?;
        if n > 0 {
            self.bytes_read.fetch_add(n as u64, Ordering::Relaxed);
        }
        Ok(n)
    }
}

/// Internal `Write` wrapper that counts accepted bytes without taking ownership of return state.
struct CountingWriter<W: Write> {
    inner: W,
    written: Arc<AtomicU64>,
}

impl<W: Write> Write for CountingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.written.fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Internal `Write` wrapper that rejects payloads exceeding a hard byte bound.
struct BoundedVecWriter {
    buf: Vec<u8>,
    max_bytes: u64,
}

impl Write for BoundedVecWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let next = (self.buf.len() as u64).saturating_add(data.len() as u64);
        if next > self.max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("RAR entry payload exceeds {} byte limit", self.max_bytes),
            ));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Opened RAR archive session for streaming extraction into caller-owned `Write` sinks.
pub struct RarArchiveSession {
    path: PathBuf,
    archive: RarsArchive,
    extra_volumes: Vec<RarsArchive>,
    volumes: Vec<PathBuf>,
    password: Option<Vec<u8>>,
    is_solid: bool,
    is_multi_volume: bool,
    has_encrypted_headers: bool,
    entry_count: usize,
    legacy_encoding: Option<rars::filename::LegacyNameEncoding>,
}

impl RarArchiveSession {
    pub fn is_solid(&self) -> bool {
        self.is_solid
    }

    pub fn is_multi_volume(&self) -> bool {
        self.is_multi_volume
    }

    pub fn has_encrypted_headers(&self) -> bool {
        self.has_encrypted_headers
    }

    pub fn volumes(&self) -> &[PathBuf] {
        &self.volumes
    }

    pub fn entry_count(&self) -> usize {
        self.entry_count
    }

    /// Streams entries in archive order in a single decoder pass.
    ///
    /// - On **solid** archives, `RarEntryDecision::Skip` for payload members drains into
    ///   `std::io::sink()` so the shared LZ window stays synchronized for later entries.
    /// - On **non-solid** single-volume archives, `RarEntryDecision::Skip` passes
    ///   `ExtractionDecision::Skip` to `rars`, avoiding reading or decompressing zeroed /
    ///   hole-punched payloads from earlier reclaimed entries.
    pub fn extract_pass<F>(&self, mut decide: F) -> Result<RarPassOutcome>
    where
        F: FnMut(usize, &str) -> Result<RarEntryDecision>,
    {
        self.extract_pass_with_error_handler(&mut decide, |_, err| Err(anyhow!("{}", err)))
    }

    /// Like [`Self::extract_pass`], with an explicit per-entry error callback for continuing
    /// past independent non-solid member errors.
    ///
    /// Returns `Ok(true)` from `on_error` to continue to the next independent member, or
    /// `Ok(false)` / `Err(..)` to abort.
    pub fn extract_pass_with_error_handler<F, E>(
        &self,
        mut decide: F,
        mut on_error: E,
    ) -> Result<RarPassOutcome>
    where
        F: FnMut(usize, &str) -> Result<RarEntryDecision>,
        E: FnMut(usize, &anyhow::Error) -> Result<bool>,
    {
        if self.is_multi_volume && !self.extra_volumes.is_empty() {
            return self.extract_multivolume_pass(&mut decide);
        }

        let index = std::cell::Cell::new(0usize);
        let legacy = self.legacy_encoding;
        let is_solid = self.is_solid;
        let opts = ArchiveReadOptions::with_optional_password(self.password.as_deref());

        let outcome = self.archive.extract_with_control_and_errors(
            opts,
            |member| {
                let current_idx = index.get();
                index.set(current_idx + 1);
                let name = member
                    .decoded_name(legacy)
                    .map(|c| String::from_utf8_lossy(&c).into_owned())
                    .unwrap_or_else(|_| member.meta.name_lossy());

                let decision = decide(current_idx, &name)
                    .map_err(|e| RarsError::from(std::io::Error::other(e.to_string())))?;

                Ok(match decision {
                    RarEntryDecision::Extract(writer) => ExtractionDecision::Extract(writer),
                    RarEntryDecision::Skip => {
                        if is_solid && member.meta.has_payload() {
                            ExtractionDecision::Extract(Box::new(std::io::sink()))
                        } else {
                            ExtractionDecision::Skip
                        }
                    }
                    RarEntryDecision::Stop => ExtractionDecision::Stop,
                })
            },
            |_, err| {
                // `index` was already incremented when entering `decide`.
                let failed_idx = index.get().saturating_sub(1);
                let wrapped = anyhow!("RAR extraction error at entry {}: {}", failed_idx, err);
                match on_error(failed_idx, &wrapped) {
                    Ok(true) => Ok(ExtractionErrorAction::Continue),
                    Ok(false) => Ok(ExtractionErrorAction::Abort),
                    Err(e) => Err(RarsError::from(std::io::Error::other(e.to_string()))),
                }
            },
        )?;

        Ok(match outcome {
            ExtractionOutcome::Complete => RarPassOutcome::Complete,
            ExtractionOutcome::Stopped => RarPassOutcome::Stopped,
        })
    }

    fn extract_multivolume_pass<F>(&self, decide: &mut F) -> Result<RarPassOutcome>
    where
        F: FnMut(usize, &str) -> Result<RarEntryDecision>,
    {
        let mut archives = Vec::with_capacity(1 + self.extra_volumes.len());
        archives.push(self.archive.clone());
        archives.extend(self.extra_volumes.iter().cloned());

        let merged = rars::volume_members(&archives)
            .map_err(|e| anyhow!("Failed to merge multi-volume RAR members: {}", e))?;
        let raw_names: Vec<Vec<u8>> = merged.iter().map(|m| m.meta.name.clone()).collect();

        let cancel = ReadCancellation::default();
        let stopped = Arc::new(AtomicBool::new(false));
        let mut opts = ArchiveReadOptions::with_optional_password(self.password.as_deref());
        opts = opts.with_cancellation(&cancel);

        let mut cursor = 0usize;
        let legacy = self.legacy_encoding;
        let res = rars::extract_volumes_to_with_options(&archives, opts, |meta| {
            let current_idx = raw_names[cursor..]
                .iter()
                .position(|n| n.as_slice() == meta.name_bytes())
                .map(|rel| cursor + rel)
                .unwrap_or(cursor);
            cursor = current_idx.saturating_add(1);
            let name =
                rars::filename::decoded_name(meta.name_bytes(), meta.name_is_unicode, legacy)
                    .map(|c| String::from_utf8_lossy(&c).into_owned())
                    .unwrap_or_else(|_| meta.name_lossy());

            let decision = decide(current_idx, &name)
                .map_err(|e| RarsError::from(std::io::Error::other(e.to_string())))?;

            match decision {
                RarEntryDecision::Extract(writer) => Ok(writer),
                RarEntryDecision::Skip => Ok(Box::new(std::io::sink())),
                RarEntryDecision::Stop => {
                    stopped.store(true, Ordering::Relaxed);
                    cancel.cancel();
                    Ok(Box::new(std::io::sink()))
                }
            }
        });

        match res {
            Ok(()) => Ok(if stopped.load(Ordering::Relaxed) {
                RarPassOutcome::Stopped
            } else {
                RarPassOutcome::Complete
            }),
            Err(e)
                if stopped.load(Ordering::Relaxed)
                    && matches!(e.root_cause(), RarsError::Cancelled) =>
            {
                Ok(RarPassOutcome::Stopped)
            }
            Err(e) => Err(anyhow!("Multi-volume RAR extraction failed: {}", e)),
        }
    }

    /// Extracts a single entry at `entry_index` into a caller-owned `Write` sink and
    /// returns the number of uncompressed bytes written.
    pub fn extract_entry_to<W: Write + 'static>(
        &self,
        entry_index: usize,
        writer: W,
    ) -> Result<u64> {
        let written = Arc::new(AtomicU64::new(0));
        let mut writer_slot = Some(CountingWriter {
            inner: writer,
            written: Arc::clone(&written),
        });
        let mut found = false;

        self.extract_pass(|idx, _| {
            if idx == entry_index {
                found = true;
                let w = writer_slot
                    .take()
                    .ok_or_else(|| anyhow!("Duplicate RAR entry index {}", entry_index))?;
                Ok(RarEntryDecision::Extract(Box::new(w)))
            } else if idx > entry_index {
                Ok(RarEntryDecision::Stop)
            } else {
                Ok(RarEntryDecision::Skip)
            }
        })?;

        if !found {
            bail!(
                "RAR entry index {} out of range (total {})",
                entry_index,
                self.entry_count
            );
        }

        Ok(written.load(Ordering::Relaxed))
    }

    /// Reads raw payload bytes for a single entry, enforcing `max_bytes` (e.g. for RAR4 symlink targets).
    pub fn read_entry_bytes_bounded(&self, entry_index: usize, max_bytes: u64) -> Result<Vec<u8>> {
        let out = Arc::new(std::sync::Mutex::new(BoundedVecWriter {
            buf: Vec::new(),
            max_bytes,
        }));
        struct SharedBoundedWriter(Arc<std::sync::Mutex<BoundedVecWriter>>);
        impl Write for SharedBoundedWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0
                    .lock()
                    .map_err(|_| std::io::Error::other("bounded writer lock poisoned"))?
                    .write(buf)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        self.extract_entry_to(entry_index, SharedBoundedWriter(Arc::clone(&out)))?;
        let guard = out
            .lock()
            .map_err(|_| anyhow!("bounded writer lock poisoned"))?;
        Ok(guard.buf.clone())
    }

    /// Streams a single verified non-solid, unencrypted, non-split RAR5 entry with
    /// strictly monotonic compressed-byte consumption progress for `--stream-reclaim`.
    ///
    /// - `m0` (stored): reads directly from the archive `File` range `[data_offset, data_end)`
    ///   with byte-exact progress.
    /// - `m1..=m5` (compressed): uses `rars::codec::rar50::Unpack50Decoder` serially
    ///   (`with_decode_workers(0)`); progress granularity is per RAR5 compressed block
    ///   (copied into RAM by `rars` before invoking the output sink, never re-read).
    ///
    /// `on_progress(confirmed_consumed_offset, uncompressed_bytes_written)` is called
    /// monotonically with `data_offset <= confirmed_consumed_offset <= data_end`.
    ///
    /// If the entry is ineligible or hits `StreamDecodeError::FilteredMember`, returns
    /// `Ok(RarStreamOutcome::Fallback(reason))` so the caller can fall back safely without
    /// mid-entry reclamation.
    pub fn stream_entry_with_progress<W, P>(
        &self,
        entry_index: usize,
        writer: &mut W,
        mut on_progress: P,
    ) -> Result<RarStreamOutcome>
    where
        W: Write,
        P: FnMut(u64, u64) -> Result<()>,
    {
        if self.is_solid || self.is_multi_volume || self.has_encrypted_headers {
            return Ok(RarStreamOutcome::Fallback(
                "RAR archive is solid, multi-volume, or header-encrypted".to_string(),
            ));
        }
        let Some(rar5) = self.archive.as_rar50() else {
            return Ok(RarStreamOutcome::Fallback(
                "Mid-entry stream-reclaim is only supported for RAR5 archives".to_string(),
            ));
        };
        let Some(fh) = rar5.files().nth(entry_index) else {
            bail!(
                "RAR5 entry index {} out of range (total {})",
                entry_index,
                rar5.files().count()
            );
        };
        if fh.encrypted || fh.is_solid() || fh.is_split_before() || fh.is_split_after() {
            return Ok(RarStreamOutcome::Fallback(
                "RAR5 entry is encrypted, solid, or split".to_string(),
            ));
        }
        if fh.is_directory() || fh.is_redirection() {
            return Ok(RarStreamOutcome::Fallback(
                "RAR5 entry is a directory or symlink".to_string(),
            ));
        }
        if fh.known_unpacked_size().is_none() {
            return Ok(RarStreamOutcome::Fallback(
                "RAR5 entry has unknown unpacked size".to_string(),
            ));
        }
        let info = match fh.decoded_compression_info() {
            Ok(i) => i,
            Err(e) => {
                return Ok(RarStreamOutcome::Fallback(format!(
                    "Unsupported RAR5 compression info: {}",
                    e
                )))
            }
        };
        if info.method > 5 {
            return Ok(RarStreamOutcome::Fallback(format!(
                "Unsupported RAR5 compression method m{}",
                info.method
            )));
        }

        let data_offset = fh.block.data_range.start as u64;
        let data_end = fh.block.data_range.end as u64;
        let packed_size = data_end.saturating_sub(data_offset);
        if packed_size != fh.packed_size() {
            return Ok(RarStreamOutcome::Fallback(format!(
                "RAR5 packed size mismatch (header={}, range={})",
                fh.packed_size(),
                packed_size
            )));
        }

        // Determine declared integrity checks (CRC-32 and/or BLAKE2sp).
        let expected_blake2sp: Option<[u8; 32]> = match &fh.hash {
            Some(h) if h.hash_type == 0x00 && h.data.len() == 32 => {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&h.data);
                Some(arr)
            }
            Some(h) => {
                return Ok(RarStreamOutcome::Fallback(format!(
                    "Unsupported RAR5 hash type 0x{:02X}",
                    h.hash_type
                )));
            }
            None => None,
        };
        // Per rars extract.rs, BLAKE2sp supersedes data_crc32 when both are present.
        let expected_crc32 = if expected_blake2sp.is_some() {
            None
        } else {
            fh.data_crc32
        };

        let mut file = File::open(&self.path)
            .with_context(|| format!("Failed to open RAR5 archive {:?}", self.path))?;
        file.seek(SeekFrom::Start(data_offset))?;

        let bytes_read = Arc::new(AtomicU64::new(0));
        let mut counting = CountingRead {
            inner: file.take(packed_size),
            bytes_read: Arc::clone(&bytes_read),
            max_bytes: packed_size,
        };

        let mut crc_hasher = expected_crc32.map(|_| Crc32Hasher::new());
        let mut blake_hasher = expected_blake2sp.map(|_| blake2s_simd::blake2sp::State::new());
        let mut written = 0u64;
        let mut last_reported_offset = data_offset;

        let mut feed_bytes = |bytes: &[u8]| -> Result<u64> {
            if let Some(h) = crc_hasher.as_mut() {
                h.update(bytes);
            }
            if let Some(h) = blake_hasher.as_mut() {
                h.update(bytes);
            }
            writer.write_all(bytes)?;
            written = written.saturating_add(bytes.len() as u64);
            Ok(written)
        };

        let mut report_progress = |written_now: u64| -> Result<()> {
            let consumed = bytes_read.load(Ordering::Relaxed).min(packed_size);
            let abs_offset = data_offset.saturating_add(consumed).min(data_end);
            if abs_offset >= last_reported_offset {
                last_reported_offset = abs_offset;
                on_progress(abs_offset, written_now)?;
            }
            Ok(())
        };

        if info.method == 0 {
            let mut buf = [0u8; 64 * 1024];
            loop {
                let n = counting.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                let written_now = feed_bytes(&buf[..n])?;
                report_progress(written_now)?;
            }
        } else {
            let Ok(unpacked_usize) = usize::try_from(fh.unpacked_size) else {
                return Ok(RarStreamOutcome::Fallback(
                    "RAR5 entry unpacked size exceeds usize".to_string(),
                ));
            };
            let Ok(dict_usize) = usize::try_from(info.dictionary_size) else {
                return Ok(RarStreamOutcome::Fallback(
                    "RAR5 dictionary size exceeds usize".to_string(),
                ));
            };

            let mut decoder = Unpack50Decoder::new().with_decode_workers(0);
            let mut repeat_scratch = [0u8; 8192];
            let res = decoder.decode_member_from_reader_with_dictionary_to_sink(
                &mut counting,
                info.coding_version(),
                unpacked_usize,
                dict_usize,
                false,
                |chunk| -> Result<()> {
                    let mut written_now = 0u64;
                    match chunk {
                        DecodedChunk::Bytes(bytes) => {
                            written_now = feed_bytes(bytes)?;
                        }
                        DecodedChunk::Repeated { byte, mut len } => {
                            if repeat_scratch[0] != byte {
                                repeat_scratch.fill(byte);
                            }
                            while len > 0 {
                                let take = len.min(repeat_scratch.len());
                                written_now = feed_bytes(&repeat_scratch[..take])?;
                                len -= take;
                            }
                        }
                    }
                    report_progress(written_now)?;
                    Ok(())
                },
            );

            match res {
                Ok(()) => {}
                Err(StreamDecodeError::FilteredMember) => {
                    return Ok(RarStreamOutcome::Fallback(
                        "RAR5 entry uses filters incompatible with Unpack50Decoder streaming"
                            .to_string(),
                    ));
                }
                Err(StreamDecodeError::Sink(e)) => return Err(e),
                Err(StreamDecodeError::Decode(e)) => {
                    return Err(anyhow!(
                        "RAR5 streaming decode failed at entry {}: {}",
                        entry_index,
                        e
                    ));
                }
            }
        }

        if written != fh.unpacked_size {
            bail!(
                "RAR5 entry {} unpacked size mismatch (expected {}, got {})",
                entry_index,
                fh.unpacked_size,
                written
            );
        }

        if let (Some(expected), Some(hasher)) = (expected_crc32, crc_hasher) {
            let actual = hasher.finalize();
            if actual != expected {
                bail!(
                    "RAR5 entry {} CRC-32 mismatch (expected 0x{:08X}, got 0x{:08X})",
                    entry_index,
                    expected,
                    actual
                );
            }
        }

        if let (Some(expected), Some(hasher)) = (expected_blake2sp, blake_hasher) {
            let actual: [u8; 32] = *hasher.finalize().as_array();
            if actual != expected {
                bail!("RAR5 entry {} BLAKE2sp digest mismatch", entry_index);
            }
        }

        writer.flush()?;
        let final_consumed = bytes_read.load(Ordering::Relaxed).min(packed_size);
        let final_offset = data_offset.saturating_add(final_consumed).min(data_end);
        if final_offset > last_reported_offset {
            on_progress(final_offset, written)?;
        }

        Ok(RarStreamOutcome::Completed {
            bytes_written: written,
            bytes_consumed: final_consumed,
        })
    }
}

/// High-level streaming RAR extractor facade.
pub struct RarExtractor;

impl RarExtractor {
    /// Opens a single-volume or multi-volume RAR archive for streaming extraction.
    pub fn open(path: &Path, password: Option<&[u8]>) -> Result<RarArchiveSession> {
        let opts = ArchiveReadOptions::with_optional_password(password);
        let archive = ArchiveReader::read_path_with_options(path, opts)
            .map_err(|e| map_rars_open_error(e, path))?;

        if archive.family() == ArchiveFamily::Rar13 {
            bail!("Legacy RAR 1.3/1.4 archives are not supported (only RAR4/RAR 1.5–4.x and RAR5)");
        }

        let volumes = discover_volumes(&archive, path);
        let is_multi_volume = archive.is_volume() || volumes.len() > 1;
        let mut extra_volumes = Vec::new();
        if volumes.len() > 1 {
            for vol_path in &volumes[1..] {
                let vol_opts = ArchiveReadOptions::with_optional_password(password);
                let vol = ArchiveReader::read_path_with_options(vol_path, vol_opts)
                    .map_err(|e| map_rars_open_error(e, vol_path))?;
                extra_volumes.push(vol);
            }
        }

        let has_encrypted_headers = archive.has_encrypted_headers();
        let entry_count = if extra_volumes.is_empty() {
            archive.member_refs().count()
        } else {
            let mut all = Vec::with_capacity(1 + extra_volumes.len());
            all.push(archive.clone());
            all.extend(extra_volumes.iter().cloned());
            rars::volume_members(&all)
                .map(|m| m.len())
                .unwrap_or_else(|_| archive.member_refs().count())
        };
        let is_solid = archive.has_solid_flag() || archive.member_refs().any(|m| m.is_solid());
        let legacy_encoding = archive.detect_legacy_name_encoding();

        Ok(RarArchiveSession {
            path: path.to_path_buf(),
            archive,
            extra_volumes,
            volumes,
            password: password.map(|p| p.to_vec()),
            is_solid,
            is_multi_volume,
            has_encrypted_headers,
            entry_count,
            legacy_encoding,
        })
    }

    /// Convenience helper to extract one entry into a caller-owned `Write` sink.
    pub fn extract_entry_to<W: Write + 'static>(
        path: &Path,
        entry_index: usize,
        password: Option<&[u8]>,
        writer: W,
    ) -> Result<u64> {
        let session = Self::open(path, password)?;
        session.extract_entry_to(entry_index, writer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    use tempfile::tempdir;

    fn has_rar_cli() -> bool {
        Command::new("rar")
            .arg("-?")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    fn run_rar(cwd: &Path, args: &[&str]) {
        let out = Command::new("rar")
            .args(args)
            .current_dir(cwd)
            .output()
            .expect("failed to execute rar CLI");
        assert!(
            out.status.success(),
            "rar {:?} failed (code {:?}):\nstdout: {}\nstderr: {}",
            args,
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn test_rar5_non_solid_stored_compressed_and_resume_after_zeroing() {
        if !has_rar_cli() {
            return;
        }
        let dir = tempdir().unwrap();
        let a_data: Vec<u8> = (0..128 * 1024).map(|i| (i % 251) as u8).collect();
        let b_data: Vec<u8> = b"second entry survives hole-punch zeroing! ".repeat(4096);
        let c_data: Vec<u8> = b"unicode-hello-\xc3\xa9\xf0\x9f\xa6\x80".to_vec();

        std::fs::write(dir.path().join("a.bin"), &a_data).unwrap();
        std::fs::write(dir.path().join("b.txt"), &b_data).unwrap();
        std::fs::create_dir_all(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("sub/café.txt"), &c_data).unwrap();

        let archive_path = dir.path().join("nonsolid.rar");
        run_rar(
            dir.path(),
            &[
                "a",
                "-ma5",
                "-s-",
                "-m3",
                "nonsolid.rar",
                "a.bin",
                "b.txt",
                "sub",
            ],
        );

        let insp = RarInspector::inspect(&archive_path).unwrap();
        assert_eq!(insp.format, ArchiveFormat::Rar5);
        assert!(!insp.is_solid);
        assert!(!insp.is_multi_volume);
        assert!(!insp.has_encrypted_headers);
        assert!(!insp.has_overlapping_entries);
        assert!(
            insp.reclaim_supported,
            "expected reclaim_supported, blocked reason: {:?}",
            insp.reclaim_blocked_reason
        );
        assert!(insp.stream_reclaim_supported);
        assert!(insp.central_directory_offset <= insp.file_size);

        // Locate a.bin and b.txt entries
        let idx_a = insp.entries.iter().position(|e| e.name == "a.bin").unwrap();
        let idx_b = insp.entries.iter().position(|e| e.name == "b.txt").unwrap();
        let idx_c = insp
            .entries
            .iter()
            .position(|e| e.name == "sub/café.txt")
            .unwrap();
        let entry_a = &insp.entries[idx_a];
        let entry_b = &insp.entries[idx_b];
        assert!(entry_a.reclaimable);
        assert!(entry_a.has_crc32);
        assert_eq!(
            entry_b.compression_method,
            CompressionMethod::Unsupported(0x1503)
        );
        assert_eq!(entry_b.compression_method.as_str(), "RAR5-m3");
        assert!(entry_b.compression_method.is_supported_in_build());
        assert!(entry_a.unix_mode.is_some());
        assert_eq!(
            entry_a.external_attributes >> 16,
            entry_a.unix_mode.unwrap()
        );
        assert!(entry_a.data_end_offset() <= entry_a.reclaim_ceiling_offset.unwrap());
        assert!(entry_a.data_end_offset() <= insp.central_directory_offset);

        // Verify top-level ArchiveInspector dispatches RAR5 transparently
        let via_dispatch = crate::archive::ArchiveInspector::inspect(&archive_path).unwrap();
        assert_eq!(via_dispatch.format, ArchiveFormat::Rar5);
        assert_eq!(via_dispatch.total_entries, insp.total_entries);

        // Extract a.bin and verify exact bytes
        let session = RarExtractor::open(&archive_path, None).unwrap();
        let got_a = session
            .read_entry_bytes_bounded(idx_a, a_data.len() as u64 + 1)
            .unwrap();
        assert_eq!(got_a, a_data);

        // Simulate entry-level hole punching by zeroing a.bin's exact payload range [data_offset, data_end)
        {
            let mut f = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&archive_path)
                .unwrap();
            let zeros = vec![0u8; entry_a.compressed_size as usize];
            f.seek(SeekFrom::Start(entry_a.data_offset)).unwrap();
            f.write_all(&zeros).unwrap();
            f.sync_all().unwrap();
        }

        // Re-inspecting and resuming (skipping a.bin) must STILL succeed cleanly!
        let insp_after = RarInspector::inspect(&archive_path).unwrap();
        assert!(insp_after.reclaim_supported);
        let session_after = RarExtractor::open(&archive_path, None).unwrap();
        let got_b = session_after
            .read_entry_bytes_bounded(idx_b, b_data.len() as u64 + 1)
            .unwrap();
        assert_eq!(got_b, b_data);
        let got_c = session_after
            .read_entry_bytes_bounded(idx_c, c_data.len() as u64 + 1)
            .unwrap();
        assert_eq!(got_c, c_data);
    }

    #[test]
    fn test_rar5_stored_blake2sp_and_symlink() {
        if !has_rar_cli() {
            return;
        }
        let dir = tempdir().unwrap();
        let payload = b"stored payload for blake2sp check".repeat(50);
        std::fs::write(dir.path().join("data.bin"), &payload).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("data.bin", dir.path().join("link.bin")).unwrap();

        let archive_path = dir.path().join("stored_b2.rar");
        #[cfg(unix)]
        run_rar(
            dir.path(),
            &[
                "a",
                "-ma5",
                "-s-",
                "-m0",
                "-htb",
                "-ol",
                "stored_b2.rar",
                "data.bin",
                "link.bin",
            ],
        );
        #[cfg(not(unix))]
        run_rar(
            dir.path(),
            &[
                "a",
                "-ma5",
                "-s-",
                "-m0",
                "-htb",
                "stored_b2.rar",
                "data.bin",
            ],
        );

        let insp = RarInspector::inspect(&archive_path).unwrap();
        assert!(insp.reclaim_supported);
        let data_e = insp.entries.iter().find(|e| e.name == "data.bin").unwrap();
        assert_eq!(data_e.compression_method, CompressionMethod::Stored);
        assert!(data_e.blake2sp.is_some());
        assert!(!data_e.has_crc32);

        #[cfg(unix)]
        {
            let link_e = insp.entries.iter().find(|e| e.name == "link.bin").unwrap();
            assert!(link_e.is_symlink);
            assert_eq!(link_e.symlink_target.as_deref(), Some("data.bin"));
            assert!(!link_e.reclaimable);
            assert_eq!((link_e.external_attributes >> 16) & 0o170000, 0o120000);
        }

        let session = RarExtractor::open(&archive_path, None).unwrap();
        let got = session
            .read_entry_bytes_bounded(data_e.index, payload.len() as u64 + 1)
            .unwrap();
        assert_eq!(got, payload);
    }

    #[test]
    fn test_rar5_solid_fails_closed_and_skips_cleanly() {
        if !has_rar_cli() {
            return;
        }
        let dir = tempdir().unwrap();
        let d1 = b"first solid file repeating data ".repeat(1000);
        let d2 = b"first solid file repeating data + second suffix".repeat(800);
        std::fs::write(dir.path().join("1.txt"), &d1).unwrap();
        std::fs::write(dir.path().join("2.txt"), &d2).unwrap();

        let archive_path = dir.path().join("solid.rar");
        run_rar(
            dir.path(),
            &["a", "-ma5", "-s", "-m5", "solid.rar", "1.txt", "2.txt"],
        );

        let insp = RarInspector::inspect(&archive_path).unwrap();
        assert!(insp.is_solid);
        assert!(!insp.reclaim_supported);
        assert!(!insp.stream_reclaim_supported);
        assert!(insp.reclaim_blocked_reason.is_some());
        assert!(insp.entries.iter().all(|e| !e.reclaimable));

        // Skip entry 0 (1.txt) and extract entry 1 (2.txt) — session must keep solid LZ state!
        let idx2 = insp.entries.iter().position(|e| e.name == "2.txt").unwrap();
        let session = RarExtractor::open(&archive_path, None).unwrap();
        assert!(session.is_solid());
        let got2 = session
            .read_entry_bytes_bounded(idx2, d2.len() as u64 + 1)
            .unwrap();
        assert_eq!(got2, d2);
    }

    #[test]
    fn test_rar5_encrypted_data_and_headers() {
        if !has_rar_cli() {
            return;
        }
        let dir = tempdir().unwrap();
        let payload = b"secret content 1234567890".repeat(64);
        std::fs::write(dir.path().join("secret.txt"), &payload).unwrap();

        let p_path = dir.path().join("enc_data.rar");
        run_rar(
            dir.path(),
            &["a", "-ma5", "-s-", "-psecret", "enc_data.rar", "secret.txt"],
        );
        let insp_p = RarInspector::inspect(&p_path).unwrap();
        assert!(!insp_p.has_encrypted_headers);
        assert!(!insp_p.reclaim_supported);
        assert!(insp_p.entries[0].is_encrypted());
        assert!(!insp_p.entries[0].reclaimable);
        assert!(RarExtractor::extract_entry_to(&p_path, 0, None, Vec::<u8>::new()).is_err());
        let got_p = RarExtractor::open(&p_path, Some(b"secret"))
            .unwrap()
            .read_entry_bytes_bounded(0, payload.len() as u64 + 1)
            .unwrap();
        assert_eq!(got_p, payload);

        let hp_path = dir.path().join("enc_headers.rar");
        run_rar(
            dir.path(),
            &[
                "a",
                "-ma5",
                "-s-",
                "-hpsecret",
                "enc_headers.rar",
                "secret.txt",
            ],
        );
        let no_pw_err = RarInspector::inspect(&hp_path).unwrap_err();
        assert!(
            no_pw_err.to_string().contains("-hp")
                || no_pw_err.to_string().to_lowercase().contains("password"),
            "unexpected error for -hp without password: {}",
            no_pw_err
        );
        assert!(RarInspector::inspect_with_password(&hp_path, Some(b"wrong")).is_err());
        let insp_hp = RarInspector::inspect_with_password(&hp_path, Some(b"secret")).unwrap();
        assert!(insp_hp.has_encrypted_headers);
        assert!(!insp_hp.reclaim_supported);
        assert!(insp_hp.entries.iter().all(|e| !e.reclaimable));
        let got_hp = RarExtractor::open(&hp_path, Some(b"secret"))
            .unwrap()
            .read_entry_bytes_bounded(0, payload.len() as u64 + 1)
            .unwrap();
        assert_eq!(got_hp, payload);
    }

    #[test]
    fn test_rar5_multivolume_fails_closed_and_extracts() {
        if !has_rar_cli() {
            return;
        }
        let dir = tempdir().unwrap();
        let data: Vec<u8> = (0..180_000usize).map(|i| ((i * 37) % 256) as u8).collect();
        std::fs::write(dir.path().join("big.bin"), &data).unwrap();

        run_rar(
            dir.path(),
            &["a", "-ma5", "-s-", "-m0", "-v60k", "multi.rar", "big.bin"],
        );
        let part1 = dir.path().join("multi.part1.rar");
        assert!(part1.exists());

        let insp = RarInspector::inspect(&part1).unwrap();
        assert!(insp.is_multi_volume);
        assert!(insp.volumes.len() >= 3, "got volumes: {:?}", insp.volumes);
        assert!(!insp.reclaim_supported);
        assert!(insp.entries.iter().all(|e| !e.reclaimable));

        let session = RarExtractor::open(&part1, None).unwrap();
        let got = session
            .read_entry_bytes_bounded(0, data.len() as u64 + 1)
            .unwrap();
        assert_eq!(got, data);
    }

    #[test]
    fn test_rar5_scanner_rejects_corrupted_header_crc() {
        if !has_rar_cli() {
            return;
        }
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("f.txt"), b"abcdefg").unwrap();
        let archive_path = dir.path().join("badcrc.rar");
        run_rar(dir.path(), &["a", "-ma5", "-s-", "badcrc.rar", "f.txt"]);

        let mut bytes = std::fs::read(&archive_path).unwrap();
        // Flip a bit in the main header CRC (immediately after 8-byte RAR5 signature).
        bytes[8] ^= 0xFF;
        std::fs::write(&archive_path, &bytes).unwrap();

        let scan = scan_rar5_blocks(&archive_path, 0).unwrap();
        assert!(!scan.verified);
        assert!(scan.reason.unwrap_or_default().contains("CRC mismatch"));
    }

    #[test]
    fn test_rar4_scanner_valid_and_encrypted_and_bad_crc() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("synth_v4.rar");

        let mut buf = Vec::new();
        buf.extend_from_slice(RAR4_SIGNATURE);

        // MAIN_HEAD (0x73), flags=0, size=13
        let mut main_body = vec![0x73, 0x00, 0x00, 13, 0x00];
        main_body.extend_from_slice(&[0u8; 6]);
        let main_crc = (crc32fast::hash(&main_body) & 0xFFFF) as u16;
        buf.extend_from_slice(&main_crc.to_le_bytes());
        buf.extend_from_slice(&main_body);

        // FILE_HEAD (0x74), flags=0x8000 (LONG_BLOCK), 1-byte name "a", 4-byte payload
        let payload = b"test";
        let name = b"a";
        let head_size = (7 + 25 + name.len()) as u16;
        let mut file_body = vec![0x74];
        file_body.extend_from_slice(&RAR4_LONG_BLOCK.to_le_bytes());
        file_body.extend_from_slice(&head_size.to_le_bytes());
        file_body.extend_from_slice(&(payload.len() as u32).to_le_bytes()); // PACK_SIZE
        file_body.extend_from_slice(&(payload.len() as u32).to_le_bytes()); // UNP_SIZE
        file_body.push(3); // HOST_OS = Unix
        file_body.extend_from_slice(&0u32.to_le_bytes()); // CRC
        file_body.extend_from_slice(&0u32.to_le_bytes()); // FTIME
        file_body.push(29); // UNP_VER
        file_body.push(0x30); // METHOD = stored
        file_body.extend_from_slice(&(name.len() as u16).to_le_bytes()); // NAME_SIZE
        file_body.extend_from_slice(&(0o100644u32).to_le_bytes()); // ATTR
        file_body.extend_from_slice(name);
        let file_crc = (crc32fast::hash(&file_body) & 0xFFFF) as u16;
        buf.extend_from_slice(&file_crc.to_le_bytes());
        buf.extend_from_slice(&file_body);
        let expected_data_offset = buf.len() as u64;
        buf.extend_from_slice(payload);

        // ENDARC_HEAD (0x7B), size=7
        let end_offset = buf.len() as u64;
        let end_body = vec![0x7B, 0x00, 0x00, 7, 0x00];
        let end_crc = (crc32fast::hash(&end_body) & 0xFFFF) as u16;
        buf.extend_from_slice(&end_crc.to_le_bytes());
        buf.extend_from_slice(&end_body);

        std::fs::write(&path, &buf).unwrap();
        let scan = scan_rar4_blocks(&path, 0).unwrap();
        assert!(scan.verified, "scan reason: {:?}", scan.reason);
        assert!(!scan.is_solid);
        assert!(!scan.is_multi_volume);
        assert!(!scan.has_encrypted_headers);
        assert_eq!(scan.file_blocks.len(), 1);
        assert_eq!(scan.file_blocks[0].data_offset, expected_data_offset);
        assert_eq!(scan.file_blocks[0].data_size, 4);
        assert_eq!(scan.reclaim_ceiling_offset, end_offset);
        assert_eq!(scan.end_block_offset, Some(end_offset));

        // Truncating cleanly right before ENDARC (missing END block) must fail closed.
        let trunc = &buf[..end_offset as usize];
        std::fs::write(&path, trunc).unwrap();
        let trunc_scan = scan_rar4_blocks(&path, 0).unwrap();
        assert!(!trunc_scan.verified);

        // Corrupt the ENDARC CRC -> must fail closed.
        let mut bad = buf;
        let idx = end_offset as usize;
        bad[idx] ^= 0x01;
        std::fs::write(&path, &bad).unwrap();
        let bad_scan = scan_rar4_blocks(&path, 0).unwrap();
        assert!(!bad_scan.verified);
    }

    #[test]
    fn test_rar5_qo_and_rr_ceiling_preserves_trailing_blocks() {
        if !has_rar_cli() {
            return;
        }
        let dir = tempdir().unwrap();
        let data: Vec<u8> = (0..64 * 1024).map(|i| ((i * 13) % 256) as u8).collect();
        std::fs::write(dir.path().join("payload.bin"), &data).unwrap();
        let archive_path = dir.path().join("qo_rr.rar");
        run_rar(
            dir.path(),
            &[
                "a",
                "-ma5",
                "-s-",
                "-m0",
                "-qo+",
                "-rr5",
                "qo_rr.rar",
                "payload.bin",
            ],
        );

        let insp = RarInspector::inspect(&archive_path).unwrap();
        assert!(
            insp.reclaim_supported,
            "blocked: {:?}",
            insp.reclaim_blocked_reason
        );
        let entry = &insp.entries[0];
        assert!(entry.reclaimable);
        assert!(insp.central_directory_offset < insp.file_size);
        assert!(insp.central_directory_size > 0);
        assert_eq!(entry.data_end_offset(), insp.central_directory_offset);

        // Zeroing only the file payload must leave QO/RR/End headers intact.
        {
            let mut f = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&archive_path)
                .unwrap();
            let zeros = vec![0u8; entry.compressed_size as usize];
            f.seek(SeekFrom::Start(entry.data_offset)).unwrap();
            f.write_all(&zeros).unwrap();
            f.sync_all().unwrap();
        }
        let after = RarInspector::inspect(&archive_path).unwrap();
        assert!(after.reclaim_supported);
        assert_eq!(
            after.central_directory_offset,
            insp.central_directory_offset
        );
    }

    #[test]
    fn test_legacy_v1_zip_inspection_json_deserializes() {
        let legacy_json = r#"{
            "path": "/tmp/example.zip",
            "file_size": 100,
            "identity": "abc",
            "total_entries": 1,
            "total_uncompressed_size": 10,
            "total_compressed_size": 10,
            "central_directory_offset": 60,
            "central_directory_size": 18,
            "is_zip64": false,
            "has_overlapping_entries": false,
            "entries": [{
                "index": 0,
                "name": "a.txt",
                "compressed_size": 10,
                "uncompressed_size": 10,
                "compression_method": "Stored",
                "crc32": 42,
                "local_header_offset": 0,
                "data_offset": 35,
                "is_dir": false,
                "is_symlink": false,
                "external_attributes": 0,
                "state": "Pending"
            }]
        }"#;
        let insp: ArchiveInspection = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(insp.format, ArchiveFormat::Zip);
        assert!(!insp.is_solid);
        assert!(!insp.is_multi_volume);
        assert!(insp.entries[0].has_crc32);
        assert!(!insp.entries[0].is_encrypted());
    }

    #[test]
    fn test_rar5_stream_reclaim_stored_and_compressed_monotonic() {
        if !has_rar_cli() {
            return;
        }
        let dir = tempdir().unwrap();
        let stored_data: Vec<u8> = (0..180 * 1024)
            .map(|i| ((i * 73 + 11) % 256) as u8)
            .collect();
        let comp_data: Vec<u8> =
            b"highly compressible rar5 streaming block payload 0123456789abcdef\n".repeat(40_000);
        std::fs::write(dir.path().join("stored.bin"), &stored_data).unwrap();
        std::fs::write(dir.path().join("comp.txt"), &comp_data).unwrap();

        let stored_rar = dir.path().join("stored.rar");
        run_rar(
            dir.path(),
            &[
                "a",
                "-ma5",
                "-s-",
                "-m0",
                "-htb",
                "stored.rar",
                "stored.bin",
            ],
        );
        let comp_rar = dir.path().join("comp.rar");
        run_rar(
            dir.path(),
            &["a", "-ma5", "-s-", "-m3", "comp.rar", "comp.txt"],
        );

        for (rar_path, expected) in [(&stored_rar, &stored_data), (&comp_rar, &comp_data)] {
            let insp = RarInspector::inspect(rar_path).unwrap();
            assert!(insp.stream_reclaim_supported);
            let e = &insp.entries[0];
            let data_end = e.data_end_offset();

            let session = RarExtractor::open(rar_path, None).unwrap();
            let mut out = Vec::new();
            let mut prev = e.data_offset;
            let mut calls = 0usize;
            let outcome = session
                .stream_entry_with_progress(e.index, &mut out, |consumed_abs, _written| {
                    assert!(
                        consumed_abs >= prev,
                        "non-monotonic offset: {} < {}",
                        consumed_abs,
                        prev
                    );
                    assert!(
                        consumed_abs <= data_end,
                        "offset past data_end: {} > {}",
                        consumed_abs,
                        data_end
                    );
                    prev = consumed_abs;
                    calls += 1;
                    Ok(())
                })
                .unwrap();

            match outcome {
                RarStreamOutcome::Completed {
                    bytes_written,
                    bytes_consumed,
                } => {
                    assert_eq!(bytes_written, expected.len() as u64);
                    assert!(bytes_consumed <= e.compressed_size);
                    assert!(calls > 0);
                    assert_eq!(out, *expected);
                }
                RarStreamOutcome::Fallback(reason) => {
                    panic!("unexpected fallback on plain RAR5 entry: {}", reason);
                }
            }
        }
    }
}
