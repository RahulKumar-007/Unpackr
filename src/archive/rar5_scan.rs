//! Read-only RAR5 block-header scanner and variable-length integer (`vint`) helpers.

use anyhow::{anyhow, bail, Context, Result};
use crc32fast::Hasher as Crc32Hasher;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use super::format::RAR5_SIGNATURE;
use super::rar::{ScannedFileBlock, ScannedLayout};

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
        let rec_type = read_vint_slice(&extra[..rec_end], &mut rec_pos)?;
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

#[cfg(test)]
mod proptests {
    use super::*;
    use proptest::prelude::*;
    use std::io::Cursor;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        #[test]
        fn read_vint_never_panics_and_matches_slice_variant(bytes in proptest::collection::vec(any::<u8>(), 0..32)) {
            let mut cur = Cursor::new(&bytes);
            let r_stream = read_vint(&mut cur);
            let mut pos = 0usize;
            let r_slice = read_vint_slice(&bytes, &mut pos);

            match (r_stream, r_slice) {
                (Ok((val_stream, raw)), Ok(val_slice)) => {
                    prop_assert_eq!(val_stream, val_slice);
                    prop_assert_eq!(raw.len(), pos);
                    prop_assert!(raw.len() <= 10);
                    prop_assert_eq!(&bytes[..pos], raw.as_slice());
                }
                (Err(_), Err(_)) => {}
                (a, b) => prop_assert!(false, "stream/slice mismatch: {:?} vs {:?}", a, b),
            }
        }

        #[test]
        fn rar5_extra_has_encryption_never_panics(extra in proptest::collection::vec(any::<u8>(), 0..256)) {
            let _ = rar5_extra_has_encryption(&extra);
        }
    }

    #[test]
    fn rar5_extra_zero_size_record_cannot_read_into_next_record() {
        // First record has size=0; next byte 0x01 would have been misread as RAR5_FHEXTRA_CRYPT.
        let extra = [0x00, 0x01, 0x02, 0x00];
        assert!(rar5_extra_has_encryption(&extra).is_err());

        // First record has size=1 containing continuation byte 0x81 (incomplete vint inside rec_end).
        let truncated_vint = [0x01, 0x81, 0x00];
        assert!(rar5_extra_has_encryption(&truncated_vint).is_err());
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        #[test]
        fn scan_rar5_blocks_never_panics_and_preserves_invariants(
            body in proptest::collection::vec(any::<u8>(), 0..512),
            sig_offset in 0u64..16u64,
        ) {
            let tmp = tempfile::NamedTempFile::new().unwrap();
            let mut data = vec![0u8; sig_offset as usize];
            data.extend_from_slice(RAR5_SIGNATURE);
            data.extend_from_slice(&body);
            std::fs::write(tmp.path(), &data).unwrap();
            let file_size = data.len() as u64;

            if let Ok(layout) = scan_rar5_blocks(tmp.path(), sig_offset) {
                prop_assert!(layout.reclaim_ceiling_offset <= file_size);
                if let Some(end_off) = layout.end_block_offset {
                    prop_assert!(end_off <= file_size);
                }
                if layout.verified {
                    let mut prev_end = sig_offset + RAR5_SIGNATURE.len() as u64;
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
        fn scan_rar5_blocks_handles_crafted_crc_valid_header(
            header_type in 0u8..8u8,
            header_flags in 0u8..0x3fu8,
            payload in proptest::collection::vec(any::<u8>(), 0..128),
        ) {
            let mut body = Vec::new();
            body.push(header_type);
            body.push(header_flags);
            body.extend_from_slice(&payload);

            let mut size_vint = Vec::new();
            let mut s = body.len() as u64;
            loop {
                let mut b = (s & 0x7f) as u8;
                s >>= 7;
                if s != 0 {
                    b |= 0x80;
                }
                size_vint.push(b);
                if s == 0 {
                    break;
                }
            }

            let mut hasher = Crc32Hasher::new();
            hasher.update(&size_vint);
            hasher.update(&body);
            let crc = hasher.finalize();

            let mut data = RAR5_SIGNATURE.to_vec();
            data.extend_from_slice(&crc.to_le_bytes());
            data.extend_from_slice(&size_vint);
            data.extend_from_slice(&body);

            let tmp = tempfile::NamedTempFile::new().unwrap();
            std::fs::write(tmp.path(), &data).unwrap();
            let file_size = data.len() as u64;

            if let Ok(layout) = scan_rar5_blocks(tmp.path(), 0) {
                prop_assert!(layout.reclaim_ceiling_offset <= file_size);
                for fb in &layout.file_blocks {
                    prop_assert!(fb.data_end <= file_size);
                }
            }
        }
    }
}
