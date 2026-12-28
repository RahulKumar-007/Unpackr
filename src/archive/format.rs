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

/// Maximum prefix scanned for a best-effort self-extracting (SFX) RAR stub.
pub const SFX_SCAN_LIMIT: u64 = 1024 * 1024;

/// Supported archive container formats.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ArchiveFormat {
    #[default]
    Zip,
    Rar4,
    Rar5,
}

impl ArchiveFormat {
    pub fn as_str(&self) -> &'static str {
        match self {
            ArchiveFormat::Zip => "zip",
            ArchiveFormat::Rar4 => "rar4",
            ArchiveFormat::Rar5 => "rar5",
        }
    }

    pub fn display_name(&self) -> &'static str {
        match self {
            ArchiveFormat::Zip => "ZIP",
            ArchiveFormat::Rar4 => "RAR4",
            ArchiveFormat::Rar5 => "RAR5",
        }
    }

    pub fn is_rar(&self) -> bool {
        matches!(self, ArchiveFormat::Rar4 | ArchiveFormat::Rar5)
    }

    pub fn default_extension(&self) -> &'static str {
        match self {
            ArchiveFormat::Zip => "zip",
            ArchiveFormat::Rar4 | ArchiveFormat::Rar5 => "rar",
        }
    }
}

/// Detects an archive format strictly from leading magic bytes at offset 0.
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
        Some(ArchiveFormat::Zip) => return Ok(None),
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

/// Detects the archive format of `path` by inspecting magic bytes.
///
/// Supports ZIP, RAR4 (`Rar!\x1a\x07\x00`), and RAR5 (`Rar!\x1a\x07\x01\x00`),
/// regardless of file extension, plus best-effort SFX detection for `MZ`/`\x7fELF` stubs.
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

    let head_len = file_size.min(8) as usize;
    let mut head = [0u8; 8];
    file.read_exact(&mut head[..head_len])?;

    if let Some(fmt) = detect_archive_format_from_bytes(&head[..head_len]) {
        return Ok(fmt);
    }

    if is_executable_stub(&head[..head_len]) {
        if let Some((fmt, _)) = find_rar_signature_offset(path)? {
            return Ok(fmt);
        }
    }

    bail!(
        "Unsupported or unrecognized archive format (expected ZIP, RAR4, or RAR5 magic): {:?}",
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
        assert_eq!(ArchiveFormat::default(), ArchiveFormat::Zip);
        assert!(ArchiveFormat::Rar4.is_rar());
        assert!(ArchiveFormat::Rar5.is_rar());
        assert!(!ArchiveFormat::Zip.is_rar());
        assert_eq!(ArchiveFormat::Rar5.display_name(), "RAR5");
        assert_eq!(ArchiveFormat::Rar4.default_extension(), "rar");
        assert_eq!(ArchiveFormat::Zip.default_extension(), "zip");
    }
}
