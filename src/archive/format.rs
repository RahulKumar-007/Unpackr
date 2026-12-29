use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

/// ZIP Local File Header magic (`PK\x03\x04`).
pub const ZIP_LOCAL_SIGNATURE: &[u8; 4] = b"PK\x03\x04";
/// Empty ZIP End of Central Directory magic (`PK\x05\x06`).
pub const ZIP_EMPTY_SIGNATURE: &[u8; 4] = b"PK\x05\x06";
/// Spanned ZIP magic (`PK\x07\x08`).
pub const ZIP_SPANNED_SIGNATURE: &[u8; 4] = b"PK\x07\x08";
/// RAR 1.5–4.x (RAR4) signature (`Rar!\x1a\x07\x00`).
pub const RAR4_SIGNATURE: &[u8; 7] = b"Rar!\x1a\x07\x00";
/// RAR 5.0+ (RAR5) signature (`Rar!\x1a\x07\x01\x00`).
pub const RAR5_SIGNATURE: &[u8; 8] = b"Rar!\x1a\x07\x01\x00";
/// gzip magic (`\x1f\x8b`).
pub const GZIP_SIGNATURE: &[u8; 2] = b"\x1f\x8b";
/// bzip2 magic (`BZh`).
pub const BZIP2_SIGNATURE: &[u8; 3] = b"BZh";
/// XZ magic (`\xfd7zXZ\x00`).
pub const XZ_SIGNATURE: &[u8; 6] = b"\xfd7zXZ\x00";
/// Zstandard frame magic (`\x28\xb5\x2f\xfd`).
pub const ZSTD_SIGNATURE: &[u8; 4] = b"\x28\xb5\x2f\xfd";
/// 7-Zip signature (`7z\xbc\xaf\x27\x1c`).
pub const SEVENZ_SIGNATURE: &[u8; 6] = b"7z\xbc\xaf\x27\x1c";
/// POSIX ustar/gnu TAR indicator at header offset 257.
pub const TAR_USTAR_MAGIC: &[u8; 5] = b"ustar";
/// Byte offset of `ustar` within a 512-byte TAR header block.
pub const TAR_USTAR_OFFSET: usize = 257;

/// Maximum prefix scanned for a best-effort self-extracting (SFX) RAR stub.
pub const SFX_SCAN_LIMIT: u64 = 1024 * 1024;

/// Supported archive container formats.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ArchiveFormat {
    #[default]
    Zip,
    Rar4,
    Rar5,
    Tar,
    TarGz,
    TarBz2,
    TarXz,
    TarZst,
    SevenZ,
}

impl ArchiveFormat {
    pub fn as_str(&self) -> &'static str {
        match self {
            ArchiveFormat::Zip => "zip",
            ArchiveFormat::Rar4 => "rar4",
            ArchiveFormat::Rar5 => "rar5",
            ArchiveFormat::Tar => "tar",
            ArchiveFormat::TarGz => "tar.gz",
            ArchiveFormat::TarBz2 => "tar.bz2",
            ArchiveFormat::TarXz => "tar.xz",
            ArchiveFormat::TarZst => "tar.zst",
            ArchiveFormat::SevenZ => "7z",
        }
    }

    pub fn display_name(&self) -> &'static str {
        match self {
            ArchiveFormat::Zip => "ZIP",
            ArchiveFormat::Rar4 => "RAR4",
            ArchiveFormat::Rar5 => "RAR5",
            ArchiveFormat::Tar => "TAR",
            ArchiveFormat::TarGz => "TAR.GZ",
            ArchiveFormat::TarBz2 => "TAR.BZ2",
            ArchiveFormat::TarXz => "TAR.XZ",
            ArchiveFormat::TarZst => "TAR.ZST",
            ArchiveFormat::SevenZ => "7Z",
        }
    }

    pub fn is_zip(&self) -> bool {
        matches!(self, ArchiveFormat::Zip)
    }

    pub fn is_rar(&self) -> bool {
        matches!(self, ArchiveFormat::Rar4 | ArchiveFormat::Rar5)
    }

    pub fn is_tar(&self) -> bool {
        matches!(
            self,
            ArchiveFormat::Tar
                | ArchiveFormat::TarGz
                | ArchiveFormat::TarBz2
                | ArchiveFormat::TarXz
                | ArchiveFormat::TarZst
        )
    }

    pub fn is_sevenz(&self) -> bool {
        matches!(self, ArchiveFormat::SevenZ)
    }

    pub fn default_extension(&self) -> &'static str {
        match self {
            ArchiveFormat::Zip => "zip",
            ArchiveFormat::Rar4 | ArchiveFormat::Rar5 => "rar",
            ArchiveFormat::Tar => "tar",
            ArchiveFormat::TarGz => "tar.gz",
            ArchiveFormat::TarBz2 => "tar.bz2",
            ArchiveFormat::TarXz => "tar.xz",
            ArchiveFormat::TarZst => "tar.zst",
            ArchiveFormat::SevenZ => "7z",
        }
    }
}

/// Detects an archive format strictly from leading magic bytes at offset 0 (and offset 257 for ustar TAR).
///
/// Checks RAR5 before RAR4 because both share the 6-byte prefix `Rar!\x1a\x07`.
pub fn detect_archive_format_from_bytes(bytes: &[u8]) -> Option<ArchiveFormat> {
    if bytes.starts_with(RAR5_SIGNATURE) {
        Some(ArchiveFormat::Rar5)
    } else if bytes.starts_with(RAR4_SIGNATURE) {
        Some(ArchiveFormat::Rar4)
    } else if bytes.starts_with(ZIP_LOCAL_SIGNATURE)
        || bytes.starts_with(ZIP_EMPTY_SIGNATURE)
        || bytes.starts_with(ZIP_SPANNED_SIGNATURE)
    {
        Some(ArchiveFormat::Zip)
    } else if bytes.starts_with(SEVENZ_SIGNATURE) {
        Some(ArchiveFormat::SevenZ)
    } else if bytes.starts_with(XZ_SIGNATURE) {
        Some(ArchiveFormat::TarXz)
    } else if bytes.starts_with(ZSTD_SIGNATURE) {
        Some(ArchiveFormat::TarZst)
    } else if bytes.starts_with(BZIP2_SIGNATURE)
        && (bytes.len() < 4 || (b'1'..=b'9').contains(&bytes[3]))
    {
        Some(ArchiveFormat::TarBz2)
    } else if bytes.starts_with(GZIP_SIGNATURE) {
        Some(ArchiveFormat::TarGz)
    } else if bytes.len() >= TAR_USTAR_OFFSET + TAR_USTAR_MAGIC.len()
        && &bytes[TAR_USTAR_OFFSET..TAR_USTAR_OFFSET + TAR_USTAR_MAGIC.len()] == TAR_USTAR_MAGIC
    {
        Some(ArchiveFormat::Tar)
    } else {
        None
    }
}

/// Returns `true` if `bytes` begins with a PE (`MZ`) or ELF (`\x7fELF`) executable stub.
fn is_executable_stub(bytes: &[u8]) -> bool {
    bytes.starts_with(b"MZ") || bytes.starts_with(b"\x7fELF")
}

/// Scans a byte slice for the earliest RAR5 or RAR4 signature.
fn find_rar_signature_in_slice(buf: &[u8]) -> Option<(ArchiveFormat, usize)> {
    let mut i = 0;
    while i + RAR4_SIGNATURE.len() <= buf.len() {
        if let Some(rel) = buf[i..].windows(4).position(|w| w == b"Rar!") {
            let pos = i + rel;
            if buf[pos..].starts_with(RAR5_SIGNATURE) {
                return Some((ArchiveFormat::Rar5, pos));
            }
            if buf[pos..].starts_with(RAR4_SIGNATURE) {
                return Some((ArchiveFormat::Rar4, pos));
            }
            i = pos + 4;
        } else {
            break;
        }
    }
    None
}

/// Finds the RAR4/RAR5 signature and its byte offset in `path`.
///
/// Checks offset 0 first, then performs a bounded best-effort SFX scan up to
/// [`SFX_SCAN_LIMIT`] bytes only when the file begins with an executable stub (`MZ` or `\x7fELF`).
pub fn find_rar_signature_offset(path: &Path) -> Result<Option<(ArchiveFormat, u64)>> {
    let mut file =
        File::open(path).with_context(|| format!("Failed to open archive at {:?}", path))?;
    let file_size = file.metadata()?.len();
    let head_len = file_size.min(8) as usize;
    let mut head = [0u8; 8];
    file.read_exact(&mut head[..head_len])?;

    match detect_archive_format_from_bytes(&head[..head_len]) {
        Some(fmt @ (ArchiveFormat::Rar4 | ArchiveFormat::Rar5)) => return Ok(Some((fmt, 0))),
        Some(_) => return Ok(None),
        None => {}
    }

    if !is_executable_stub(&head[..head_len]) {
        return Ok(None);
    }

    let scan_len = file_size.min(SFX_SCAN_LIMIT);
    let mut offset = 0u64;
    let mut overlap = Vec::new();
    let mut chunk = vec![0u8; 64 * 1024];

    file.seek(SeekFrom::Start(0))?;
    while offset < scan_len {
        let to_read = (scan_len - offset).min(chunk.len() as u64) as usize;
        file.read_exact(&mut chunk[..to_read])?;

        let window_start = offset.saturating_sub(overlap.len() as u64);
        let mut combined = Vec::with_capacity(overlap.len() + to_read);
        combined.extend_from_slice(&overlap);
        combined.extend_from_slice(&chunk[..to_read]);

        if let Some((fmt, pos)) = find_rar_signature_in_slice(&combined) {
            return Ok(Some((fmt, window_start + pos as u64)));
        }

        let keep = (RAR5_SIGNATURE.len() - 1).min(combined.len());
        overlap.clear();
        overlap.extend_from_slice(&combined[combined.len() - keep..]);
        offset += to_read as u64;
    }

    Ok(None)
}

/// Checks if a 512-byte TAR header block has a plausible V7/empty header fallback.
fn has_tar_extension_fallback(path: &Path, file_size: u64, head: &[u8]) -> bool {
    let is_tar_ext = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("tar"));
    if !is_tar_ext || file_size < 512 || !file_size.is_multiple_of(512) {
        return false;
    }
    // Accept all-zero empty tar archives or headers passing standard V7 octal checksum.
    if head.iter().all(|&b| b == 0) {
        return true;
    }
    if head.len() < 512 {
        return false;
    }
    let chksum_str = std::str::from_utf8(&head[148..156]).unwrap_or("");
    let trimmed = chksum_str.trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace());
    let Ok(expected) = u32::from_str_radix(trimmed, 8) else {
        return false;
    };
    let unsigned_sum: u32 = head
        .iter()
        .enumerate()
        .map(|(i, &b)| {
            if (148..156).contains(&i) {
                b' ' as u32
            } else {
                b as u32
            }
        })
        .sum();
    unsigned_sum == expected
}

/// Detects the archive format of `path` by inspecting magic bytes.
///
/// Supports ZIP, RAR4, RAR5, 7-Zip, TAR (`ustar` magic or V7 `.tar` fallback),
/// and compressed TAR streams (`.tar.gz`, `.tar.bz2`, `.tar.xz`, `.tar.zst`),
/// plus best-effort SFX RAR detection for `MZ`/`\x7fELF` stubs.
pub fn detect_archive_format(path: &Path) -> Result<ArchiveFormat> {
    let mut file =
        File::open(path).with_context(|| format!("Failed to open archive at {:?}", path))?;
    let file_size = file.metadata()?.len();
    if file_size == 0 {
        bail!(
            "File is empty and cannot be a supported archive: {:?}",
            path
        );
    }

    let head_len = file_size.min(512) as usize;
    let mut head = vec![0u8; head_len];
    file.read_exact(&mut head)?;

    if let Some(fmt) = detect_archive_format_from_bytes(&head) {
        return Ok(fmt);
    }

    if is_executable_stub(&head) {
        if let Some((fmt, _)) = find_rar_signature_offset(path)? {
            return Ok(fmt);
        }
    }

    if has_tar_extension_fallback(path, file_size, &head) {
        return Ok(ArchiveFormat::Tar);
    }

    bail!(
        "Unsupported or unrecognized archive format (expected ZIP, RAR4, RAR5, 7Z, or TAR magic): {:?}",
        path
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn test_magic_detection_from_bytes() {
        assert_eq!(
            detect_archive_format_from_bytes(b"PK\x03\x04rest"),
            Some(ArchiveFormat::Zip)
        );
        assert_eq!(
            detect_archive_format_from_bytes(b"PK\x05\x06rest"),
            Some(ArchiveFormat::Zip)
        );
        assert_eq!(
            detect_archive_format_from_bytes(b"PK\x07\x08rest"),
            Some(ArchiveFormat::Zip)
        );
        assert_eq!(
            detect_archive_format_from_bytes(b"Rar!\x1a\x07\x00\xff"),
            Some(ArchiveFormat::Rar4)
        );
        assert_eq!(
            detect_archive_format_from_bytes(b"Rar!\x1a\x07\x01\x00\xff"),
            Some(ArchiveFormat::Rar5)
        );
        assert_eq!(
            detect_archive_format_from_bytes(b"7z\xbc\xaf\x27\x1c\x00\x04"),
            Some(ArchiveFormat::SevenZ)
        );
        assert_eq!(
            detect_archive_format_from_bytes(b"\x1f\x8b\x08\x00"),
            Some(ArchiveFormat::TarGz)
        );
        assert_eq!(
            detect_archive_format_from_bytes(b"BZh91AY&SY"),
            Some(ArchiveFormat::TarBz2)
        );
        assert_eq!(detect_archive_format_from_bytes(b"BZhX"), None);
        assert_eq!(
            detect_archive_format_from_bytes(b"\xfd7zXZ\x00\x00"),
            Some(ArchiveFormat::TarXz)
        );
        assert_eq!(
            detect_archive_format_from_bytes(b"\x28\xb5\x2f\xfd\x00"),
            Some(ArchiveFormat::TarZst)
        );
        let mut ustar = [0u8; 512];
        ustar[257..262].copy_from_slice(b"ustar");
        assert_eq!(
            detect_archive_format_from_bytes(&ustar),
            Some(ArchiveFormat::Tar)
        );
        assert_eq!(detect_archive_format_from_bytes(b"Rar!\x1a\x07"), None);
        assert_eq!(detect_archive_format_from_bytes(b"not an archive"), None);
        assert_eq!(detect_archive_format_from_bytes(b""), None);
    }

    #[test]
    fn test_detect_misnamed_extension() {
        let mut rar5 = NamedTempFile::with_suffix(".bin").unwrap();
        rar5.write_all(RAR5_SIGNATURE).unwrap();
        rar5.write_all(&[0u8; 32]).unwrap();
        rar5.flush().unwrap();
        assert_eq!(
            detect_archive_format(rar5.path()).unwrap(),
            ArchiveFormat::Rar5
        );

        let mut rar4 = NamedTempFile::with_suffix(".zip").unwrap();
        rar4.write_all(RAR4_SIGNATURE).unwrap();
        rar4.write_all(&[0u8; 32]).unwrap();
        rar4.flush().unwrap();
        assert_eq!(
            detect_archive_format(rar4.path()).unwrap(),
            ArchiveFormat::Rar4
        );

        let mut zip = NamedTempFile::with_suffix(".rar").unwrap();
        zip.write_all(ZIP_LOCAL_SIGNATURE).unwrap();
        zip.write_all(&[0u8; 32]).unwrap();
        zip.flush().unwrap();
        assert_eq!(
            detect_archive_format(zip.path()).unwrap(),
            ArchiveFormat::Zip
        );

        let mut sz = NamedTempFile::with_suffix(".dat").unwrap();
        sz.write_all(SEVENZ_SIGNATURE).unwrap();
        sz.write_all(&[0u8; 32]).unwrap();
        sz.flush().unwrap();
        assert_eq!(
            detect_archive_format(sz.path()).unwrap(),
            ArchiveFormat::SevenZ
        );

        let mut ustar_file = NamedTempFile::with_suffix(".bin").unwrap();
        let mut buf = [0u8; 512];
        buf[257..262].copy_from_slice(b"ustar");
        ustar_file.write_all(&buf).unwrap();
        ustar_file.flush().unwrap();
        assert_eq!(
            detect_archive_format(ustar_file.path()).unwrap(),
            ArchiveFormat::Tar
        );
    }

    #[test]
    fn test_detect_empty_and_unknown_rejected() {
        let empty = NamedTempFile::new().unwrap();
        assert!(detect_archive_format(empty.path()).is_err());

        let mut garbage = NamedTempFile::new().unwrap();
        garbage
            .write_all(b"hello world Rar!\x1a\x07\x01\x00")
            .unwrap();
        garbage.flush().unwrap();
        // Plain text containing RAR bytes must NOT be misclassified as SFX.
        assert!(detect_archive_format(garbage.path()).is_err());
    }

    #[test]
    fn test_detect_sfx_across_chunk_boundary() {
        let mut sfx = NamedTempFile::with_suffix(".exe").unwrap();
        let mut data = vec![0u8; 64 * 1024 - 3];
        data[0..2].copy_from_slice(b"MZ");
        data.extend_from_slice(RAR5_SIGNATURE);
        data.extend_from_slice(&[0u8; 16]);
        sfx.write_all(&data).unwrap();
        sfx.flush().unwrap();

        let found = find_rar_signature_offset(sfx.path()).unwrap();
        assert_eq!(found, Some((ArchiveFormat::Rar5, 64 * 1024 - 3)));
        assert_eq!(
            detect_archive_format(sfx.path()).unwrap(),
            ArchiveFormat::Rar5
        );
    }

    #[test]
    fn test_archive_format_serde_and_helpers() {
        assert_eq!(
            serde_json::to_string(&ArchiveFormat::Zip).unwrap(),
            "\"zip\""
        );
        assert_eq!(
            serde_json::to_string(&ArchiveFormat::Rar4).unwrap(),
            "\"rar4\""
        );
        assert_eq!(
            serde_json::to_string(&ArchiveFormat::Rar5).unwrap(),
            "\"rar5\""
        );
        assert_eq!(
            serde_json::to_string(&ArchiveFormat::Tar).unwrap(),
            "\"tar\""
        );
        assert_eq!(
            serde_json::to_string(&ArchiveFormat::TarGz).unwrap(),
            "\"tar-gz\""
        );
        assert_eq!(
            serde_json::to_string(&ArchiveFormat::TarBz2).unwrap(),
            "\"tar-bz2\""
        );
        assert_eq!(
            serde_json::to_string(&ArchiveFormat::TarXz).unwrap(),
            "\"tar-xz\""
        );
        assert_eq!(
            serde_json::to_string(&ArchiveFormat::TarZst).unwrap(),
            "\"tar-zst\""
        );
        assert_eq!(
            serde_json::to_string(&ArchiveFormat::SevenZ).unwrap(),
            "\"seven-z\""
        );
        assert_eq!(ArchiveFormat::default(), ArchiveFormat::Zip);
        assert!(ArchiveFormat::Zip.is_zip());
        assert!(ArchiveFormat::Rar4.is_rar());
        assert!(ArchiveFormat::Rar5.is_rar());
        assert!(!ArchiveFormat::Zip.is_rar());
        assert!(ArchiveFormat::Tar.is_tar());
        assert!(ArchiveFormat::TarGz.is_tar());
        assert!(ArchiveFormat::TarBz2.is_tar());
        assert!(ArchiveFormat::TarXz.is_tar());
        assert!(ArchiveFormat::TarZst.is_tar());
        assert!(ArchiveFormat::SevenZ.is_sevenz());
        assert_eq!(ArchiveFormat::Rar5.display_name(), "RAR5");
        assert_eq!(ArchiveFormat::TarXz.display_name(), "TAR.XZ");
        assert_eq!(ArchiveFormat::SevenZ.display_name(), "7Z");
        assert_eq!(ArchiveFormat::Rar4.default_extension(), "rar");
        assert_eq!(ArchiveFormat::Zip.default_extension(), "zip");
        assert_eq!(ArchiveFormat::TarGz.default_extension(), "tar.gz");
        assert_eq!(ArchiveFormat::SevenZ.default_extension(), "7z");
    }

    #[test]
    fn test_tar_v7_extension_fallback() {
        let mut header = [0u8; 512];
        header[0..8].copy_from_slice(b"file.txt");
        header[100..107].copy_from_slice(b"0000644");
        header[124..135].copy_from_slice(b"00000000000");
        header[148..156].fill(b' ');
        let sum: u32 = header.iter().map(|&b| b as u32).sum();
        let chksum = format!("{:06o}\0 ", sum);
        header[148..156].copy_from_slice(chksum.as_bytes());

        let mut tar = NamedTempFile::with_suffix(".tar").unwrap();
        tar.write_all(&header).unwrap();
        tar.write_all(&[0u8; 1024]).unwrap();
        tar.flush().unwrap();
        assert_eq!(
            detect_archive_format(tar.path()).unwrap(),
            ArchiveFormat::Tar
        );

        let mut non_tar = NamedTempFile::with_suffix(".bin").unwrap();
        non_tar.write_all(&header).unwrap();
        non_tar.write_all(&[0u8; 1024]).unwrap();
        non_tar.flush().unwrap();
        assert!(detect_archive_format(non_tar.path()).is_err());
    }
}
