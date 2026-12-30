//! Read-only RAR4 (RAR 1.5–4.x) block-header scanner.

use anyhow::{Context, Result};
use crc32fast::Hasher as Crc32Hasher;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use super::format::RAR4_SIGNATURE;
use super::rar::{ScannedFileBlock, ScannedLayout};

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
#[cfg(test)]
pub(super) const RAR4_LONG_BLOCK: u16 = 0x8000;
#[cfg(not(test))]
const RAR4_LONG_BLOCK: u16 = 0x8000;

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

#[cfg(test)]
mod proptests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        #[test]
        fn scan_rar4_blocks_never_panics_and_preserves_invariants(
            body in proptest::collection::vec(any::<u8>(), 0..512),
            sig_offset in 0u64..16u64,
        ) {
            let tmp = tempfile::NamedTempFile::new().unwrap();
            let mut data = vec![0u8; sig_offset as usize];
            data.extend_from_slice(RAR4_SIGNATURE);
            data.extend_from_slice(&body);
            std::fs::write(tmp.path(), &data).unwrap();
            let file_size = data.len() as u64;

            if let Ok(layout) = scan_rar4_blocks(tmp.path(), sig_offset) {
                prop_assert!(layout.reclaim_ceiling_offset <= file_size);
                if let Some(end_off) = layout.end_block_offset {
                    prop_assert!(end_off <= file_size);
                }
                if layout.verified {
                    let mut prev_end = sig_offset + RAR4_SIGNATURE.len() as u64;
                    for fb in &layout.file_blocks {
                        prop_assert!(fb.block_start >= prev_end);
                        prop_assert!(fb.header_end >= fb.block_start);
                        prop_assert!(fb.data_offset >= fb.header_end);
                        prop_assert!(fb.data_end == fb.data_offset + fb.data_size);
                        prop_assert!(fb.data_end <= fb.next_block_start);
                        prop_assert!(fb.next_block_start <= file_size);
                        prev_end = fb.next_block_start;
                    }
                    prop_assert!(layout.reclaim_ceiling_offset >= prev_end);
                }
            }
        }

        #[test]
        fn scan_rar4_blocks_handles_crafted_crc_valid_header(
            head_type in prop_oneof![
                Just(RAR4_HDR_MAIN),
                Just(RAR4_HDR_FILE),
                Just(RAR4_HDR_SUB),
                Just(RAR4_HDR_PROTECT),
                Just(RAR4_HDR_NEWSUB),
                Just(RAR4_HDR_END),
                any::<u8>(),
            ],
            head_flags in any::<u16>(),
            extra_bytes in proptest::collection::vec(any::<u8>(), 0..96),
        ) {
            let head_size = (7 + extra_bytes.len()) as u16;
            let mut rest = Vec::with_capacity(5 + extra_bytes.len());
            rest.push(head_type);
            rest.extend_from_slice(&head_flags.to_le_bytes());
            rest.extend_from_slice(&head_size.to_le_bytes());
            rest.extend_from_slice(&extra_bytes);

            let mut hasher = Crc32Hasher::new();
            hasher.update(&rest);
            let crc = (hasher.finalize() & 0xffff) as u16;

            let mut data = RAR4_SIGNATURE.to_vec();
            data.extend_from_slice(&crc.to_le_bytes());
            data.extend_from_slice(&rest);

            let tmp = tempfile::NamedTempFile::new().unwrap();
            std::fs::write(tmp.path(), &data).unwrap();
            let file_size = data.len() as u64;

            if let Ok(layout) = scan_rar4_blocks(tmp.path(), 0) {
                prop_assert!(layout.reclaim_ceiling_offset <= file_size);
                for fb in &layout.file_blocks {
                    prop_assert!(fb.data_end <= file_size);
                }
            }
        }
    }
}
