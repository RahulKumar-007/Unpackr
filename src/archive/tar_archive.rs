//! Pure-Rust TAR / compressed-TAR (`.tar`, `.tar.gz`, `.tar.bz2`, `.tar.xz`, `.tar.zst`)
//! inspector and streaming extractor.
//!
//! Safety guarantees:
//! - Never calls `tar::Archive::unpack()` or writes destination paths directly to disk.
//! - All entry extraction streams into caller-owned `Box<dyn Write>` sinks.
//! - `reclaim_supported = false` and `stream_reclaim_supported = false` (sequential stream
//!   containers have no safe mid-stream hole-punching offset table).
//! - Unix mode bits are normalized into `external_attributes = mode << 16` and `unix_mode`
//!   so `crate::security::permissions` enforces device-node rejection and sanitization.

use anyhow::{bail, Context, Result};
use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::path::Path;
use tar::{Archive as TarArchive, EntryType};

use super::entry::{ArchiveEntryMetadata, CompressionMethod, EntryState};
use super::format::{detect_archive_format, ArchiveFormat};
use super::identity::compute_archive_identity;
use super::zip::ArchiveInspection;

const DEFAULT_RECLAIM_BLOCKED_REASON: &str =
    "TAR containers are sequential streams; in-place reclamation is disabled";

/// Wraps a `File` in the appropriate decompression stream for a TAR container format.
fn open_tar_decoder(path: &Path, format: ArchiveFormat) -> Result<Box<dyn Read>> {
    let file =
        File::open(path).with_context(|| format!("Failed to open TAR archive at {:?}", path))?;
    let buffered = BufReader::with_capacity(64 * 1024, file);

    match format {
        ArchiveFormat::Tar => Ok(Box::new(buffered)),
        ArchiveFormat::TarGz => Ok(Box::new(flate2::read::MultiGzDecoder::new(buffered))),
        ArchiveFormat::TarBz2 => {
            #[cfg(feature = "bzip2")]
            {
                Ok(Box::new(bzip2::read::MultiBzDecoder::new(buffered)))
            }
            #[cfg(not(feature = "bzip2"))]
            {
                let _ = buffered;
                bail!(
                    "bzip2 (.tar.bz2) support is not enabled in this build; rebuild with --features bzip2"
                );
            }
        }
        ArchiveFormat::TarXz => Ok(Box::new(lzma_rust2::XzReader::new(buffered, true))),
        ArchiveFormat::TarZst => {
            #[cfg(feature = "zstd")]
            {
                let dec = zstd::stream::read::Decoder::new(buffered)
                    .with_context(|| format!("Failed to initialize zstd decoder for {:?}", path))?;
                Ok(Box::new(dec))
            }
            #[cfg(not(feature = "zstd"))]
            {
                let _ = buffered;
                bail!(
                    "zstd (.tar.zst) support is not enabled in this build; rebuild with --features zstd"
                );
            }
        }
        other => bail!("Expected TAR container format, got {:?}", other),
    }
}

/// Returns `true` only for relative directory entries whose path resolves solely to the
/// archive root (e.g. `.`, `./`, `.//`, `././`), which `tar -cf out.tar .` emits before
/// real entries. Never matches `..`, `../`, absolute paths, non-directories, or real names.
fn is_benign_root_dir_entry(raw_name: &str, is_dir: bool) -> bool {
    if !is_dir {
        return false;
    }
    let normalized = raw_name.replace('\\', "/");
    if normalized.starts_with('/') {
        return false;
    }
    let mut saw_dot = false;
    for comp in normalized.split('/') {
        match comp {
            "." => saw_dot = true,
            "" => {}
            _ => return false,
        }
    }
    saw_dot
}

/// Converts a `tar::EntryType` + header mode into normalized POSIX `st_mode` bits (`mode & 0xFFFF`).
fn normalize_tar_mode(entry_type: EntryType, raw_mode: u32) -> (u32, u32) {
    let perm = raw_mode & 0o7777;
    let file_type = match entry_type {
        EntryType::Regular | EntryType::GNUSparse => 0o100000,
        EntryType::Directory => 0o040000,
        EntryType::Symlink => 0o120000,
        EntryType::Char => 0o020000,
        EntryType::Block => 0o060000,
        EntryType::Fifo => 0o010000,
        _ => raw_mode & 0o170000,
    };
    let mode = file_type | perm;
    (mode << 16, mode)
}

/// Inspector for `.tar`, `.tar.gz`, `.tar.bz2`, `.tar.xz`, and `.tar.zst` archives.
pub struct TarInspector;

impl TarInspector {
    /// Streams TAR headers only (skipping file payloads efficiently) and builds an [`ArchiveInspection`].
    pub fn inspect(path: &Path) -> Result<ArchiveInspection> {
        let format = detect_archive_format(path)?;
        if !format.is_tar() {
            bail!(
                "Archive {:?} is not a TAR container (detected {})",
                path,
                format.display_name()
            );
        }
        Self::inspect_with_format(path, format)
    }

    /// Inspects a TAR archive using an already-detected [`ArchiveFormat`].
    pub fn inspect_with_format(path: &Path, format: ArchiveFormat) -> Result<ArchiveInspection> {
        let file_size = std::fs::metadata(path)
            .with_context(|| format!("Failed to stat TAR archive {:?}", path))?
            .len();
        let identity = compute_archive_identity(path)?;
        let reader = open_tar_decoder(path, format)?;
        let mut archive = TarArchive::new(reader);
        let compression_method = CompressionMethod::from_tar_format(format);

        let mut entries = Vec::new();
        let mut total_uncompressed_size = 0u64;
        let mut entry_idx = 0usize;

        let iter = archive
            .entries()
            .with_context(|| format!("Failed to read TAR entries from {:?}", path))?;

        for (raw_idx, item) in iter.enumerate() {
            let entry = item.with_context(|| {
                format!(
                    "Failed to read TAR header for entry {} in {:?}",
                    raw_idx, path
                )
            })?;
            let header = entry.header();
            let entry_type = header.entry_type();

            let raw_path = entry.path_bytes().iter().copied().collect::<Vec<u8>>();
            let name = String::from_utf8(raw_path)
                .map_err(|_| anyhow::anyhow!("Non-UTF-8 TAR entry name at index {}", raw_idx))?;

            let is_dir = entry_type.is_dir();
            if is_benign_root_dir_entry(&name, is_dir) {
                continue;
            }

            let idx = entry_idx;
            entry_idx += 1;

            let size = header
                .size()
                .with_context(|| format!("Invalid size in TAR entry '{}' (index {})", name, idx))?;
            let raw_mode = header.mode().unwrap_or(0);
            let (external_attributes, mode) = normalize_tar_mode(entry_type, raw_mode);
            let is_symlink = entry_type.is_symlink();
            let symlink_target = if is_symlink {
                entry
                    .link_name()
                    .ok()
                    .flatten()
                    .map(|p| p.to_string_lossy().into_owned())
            } else {
                None
            };

            let data_offset = entry.raw_file_position();
            let header_offset = entry.raw_header_position();
            let uncompressed_size = if is_dir || is_symlink { 0 } else { size };
            total_uncompressed_size = total_uncompressed_size
                .checked_add(uncompressed_size)
                .ok_or_else(|| anyhow::anyhow!("TAR total uncompressed size overflows u64"))?;

            entries.push(ArchiveEntryMetadata {
                index: idx,
                name,
                compressed_size: 0, // Unknown per entry for compressed TAR streams
                uncompressed_size,
                compression_method,
                crc32: 0,
                local_header_offset: header_offset,
                data_offset,
                is_dir,
                is_symlink,
                external_attributes,
                general_purpose_flags: 0,
                state: EntryState::Pending,
                is_encrypted: false,
                has_crc32: false,
                is_solid_continuation: false,
                is_split: false,
                unix_mode: Some(mode),
                reclaimable: false,
                symlink_target,
                blake2sp: None,
                header_end_offset: Some(data_offset),
                reclaim_ceiling_offset: None,
            });
        }

        Ok(ArchiveInspection {
            path: path.to_path_buf(),
            file_size,
            identity,
            total_entries: entries.len(),
            total_uncompressed_size,
            total_compressed_size: file_size,
            central_directory_offset: file_size,
            central_directory_size: 0,
            is_zip64: false,
            has_overlapping_entries: false,
            entries,
            format,
            is_solid: false,
            is_multi_volume: false,
            has_encrypted_headers: false,
            reclaim_supported: false,
            stream_reclaim_supported: false,
            reclaim_blocked_reason: Some(DEFAULT_RECLAIM_BLOCKED_REASON.to_string()),
            volumes: vec![path.to_path_buf()],
            reclaim_ceiling_offset: Some(file_size),
        })
    }
}

/// Decision returned by a caller before streaming a TAR entry payload.
pub enum TarEntryDecision {
    /// Stream this entry's uncompressed bytes into the caller-owned sink.
    Extract(Box<dyn Write>),
    /// Skip this entry (advance stream cleanly to the next header).
    Skip,
    /// Stop the extraction pass early (e.g. pause or cancel).
    Stop,
}

/// Outcome of a streaming TAR extraction pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TarPassOutcome {
    Complete,
    Stopped,
}

/// Single-pass streaming extractor for TAR and compressed-TAR containers.
pub struct TarExtractor;

impl TarExtractor {
    /// Streams entries sequentially into caller-owned `Box<dyn Write>` sinks.
    ///
    /// Never calls `tar::Archive::unpack()` or creates filesystem paths on its own.
    pub fn extract_pass<F>(path: &Path, decide: F) -> Result<TarPassOutcome>
    where
        F: FnMut(usize, &str) -> Result<TarEntryDecision>,
    {
        let format = detect_archive_format(path)?;
        if !format.is_tar() {
            bail!(
                "Archive {:?} is not a TAR container (detected {})",
                path,
                format.display_name()
            );
        }
        Self::extract_pass_with_format(path, format, decide)
    }

    /// Like [`Self::extract_pass`], using an already-detected [`ArchiveFormat`].
    pub fn extract_pass_with_format<F>(
        path: &Path,
        format: ArchiveFormat,
        mut decide: F,
    ) -> Result<TarPassOutcome>
    where
        F: FnMut(usize, &str) -> Result<TarEntryDecision>,
    {
        let reader = open_tar_decoder(path, format)?;
        let mut archive = TarArchive::new(reader);
        let iter = archive
            .entries()
            .with_context(|| format!("Failed to read TAR entries from {:?}", path))?;

        let mut entry_idx = 0usize;
        for (raw_idx, item) in iter.enumerate() {
            let mut entry = item.with_context(|| {
                format!(
                    "Failed to read TAR header for entry {} in {:?}",
                    raw_idx, path
                )
            })?;
            let is_dir = entry.header().entry_type().is_dir();
            let raw_path = entry.path_bytes().iter().copied().collect::<Vec<u8>>();
            let name = String::from_utf8(raw_path)
                .map_err(|_| anyhow::anyhow!("Non-UTF-8 TAR entry name at index {}", raw_idx))?;

            if is_benign_root_dir_entry(&name, is_dir) {
                continue;
            }

            let idx = entry_idx;
            entry_idx += 1;

            match decide(idx, &name)? {
                TarEntryDecision::Extract(mut sink) => {
                    std::io::copy(&mut entry, &mut sink).with_context(|| {
                        format!(
                            "Failed to stream TAR entry '{}' (index {}) from {:?}",
                            name, idx, path
                        )
                    })?;
                    sink.flush().with_context(|| {
                        format!("Failed to flush output sink for TAR entry '{}'", name)
                    })?;
                }
                TarEntryDecision::Skip => {}
                TarEntryDecision::Stop => return Ok(TarPassOutcome::Stopped),
            }
        }

        Ok(TarPassOutcome::Complete)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::process::Command;
    use std::sync::{Arc, Mutex};
    use tempfile::tempdir;

    fn has_tool(name: &str) -> bool {
        Command::new(name)
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    struct SharedBuf(Arc<Mutex<Vec<u8>>>);
    impl Write for SharedBuf {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn test_tar_and_compressed_variants_inspect_and_stream_extract() {
        if !has_tool("tar") {
            return;
        }
        let dir = tempdir().unwrap();
        let src = dir.path().join("src");
        std::fs::create_dir_all(src.join("sub")).unwrap();
        let alpha = b"alpha tar payload ".repeat(1024);
        let beta = b"beta nested tar payload ".repeat(512);
        std::fs::write(src.join("alpha.bin"), &alpha).unwrap();
        std::fs::write(src.join("sub/beta.txt"), &beta).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("alpha.bin", src.join("link.bin")).unwrap();

        let mut cases: Vec<(&str, &[&str], ArchiveFormat)> = vec![
            ("sample.tar", &["-cf"], ArchiveFormat::Tar),
            ("sample.tar.gz", &["-czf"], ArchiveFormat::TarGz),
        ];
        #[cfg(feature = "bzip2")]
        if has_tool("bzip2") {
            cases.push(("sample.tar.bz2", &["-cjf"], ArchiveFormat::TarBz2));
        }
        if has_tool("xz") {
            cases.push(("sample.tar.xz", &["-cJf"], ArchiveFormat::TarXz));
        }
        #[cfg(feature = "zstd")]
        if has_tool("zstd") {
            cases.push(("sample.tar.zst", &["--zstd", "-cf"], ArchiveFormat::TarZst));
        }

        for (filename, flags, expected_fmt) in cases {
            let archive_path = dir.path().join(filename);
            let mut cmd = Command::new("tar");
            cmd.args(flags).arg(&archive_path).arg("-C").arg(&src);
            cmd.arg("alpha.bin").arg("sub");
            #[cfg(unix)]
            cmd.arg("link.bin");
            let out = cmd.output().expect("tar command failed");
            assert!(
                out.status.success(),
                "tar {:?} failed: {}",
                flags,
                String::from_utf8_lossy(&out.stderr)
            );

            let insp = crate::archive::ArchiveInspector::inspect(&archive_path).unwrap();
            assert_eq!(
                insp.format, expected_fmt,
                "format mismatch for {}",
                filename
            );
            assert!(!insp.reclaim_supported);
            assert!(!insp.stream_reclaim_supported);
            assert!(insp.reclaim_blocked_reason.is_some());
            assert!(insp.entries.iter().all(|e| !e.has_crc32 && !e.reclaimable));

            let e_alpha = insp
                .entries
                .iter()
                .find(|e| e.name == "alpha.bin")
                .expect("alpha.bin missing");
            assert_eq!(e_alpha.uncompressed_size, alpha.len() as u64);
            assert!(e_alpha.unix_mode.is_some());
            assert_eq!(
                e_alpha.external_attributes >> 16,
                e_alpha.unix_mode.unwrap()
            );

            #[cfg(unix)]
            {
                let e_link = insp
                    .entries
                    .iter()
                    .find(|e| e.name == "link.bin")
                    .expect("link.bin missing");
                assert!(e_link.is_symlink);
                assert_eq!(e_link.symlink_target.as_deref(), Some("alpha.bin"));
                assert_eq!((e_link.external_attributes >> 16) & 0o170000, 0o120000);
            }

            // Stream extract only alpha.bin and sub/beta.txt, skipping everything else.
            type CapturedMap = Arc<Mutex<HashMap<String, Arc<Mutex<Vec<u8>>>>>>;
            let captured: CapturedMap = Arc::new(Mutex::new(HashMap::new()));
            let outcome = TarExtractor::extract_pass(&archive_path, |_, name| {
                if name == "alpha.bin" || name == "sub/beta.txt" {
                    let buf = Arc::new(Mutex::new(Vec::new()));
                    captured
                        .lock()
                        .unwrap()
                        .insert(name.to_string(), Arc::clone(&buf));
                    Ok(TarEntryDecision::Extract(Box::new(SharedBuf(buf))))
                } else {
                    Ok(TarEntryDecision::Skip)
                }
            })
            .unwrap();
            assert_eq!(outcome, TarPassOutcome::Complete);

            let map = captured.lock().unwrap();
            assert_eq!(*map["alpha.bin"].lock().unwrap(), alpha);
            assert_eq!(*map["sub/beta.txt"].lock().unwrap(), beta);

            // Verify Stop decision ends pass cleanly.
            let stopped = TarExtractor::extract_pass(&archive_path, |idx, _| {
                if idx == 0 {
                    Ok(TarEntryDecision::Stop)
                } else {
                    panic!("should have stopped at index 0");
                }
            })
            .unwrap();
            assert_eq!(stopped, TarPassOutcome::Stopped);
        }
    }

    #[test]
    fn test_is_benign_root_dir_entry() {
        assert!(is_benign_root_dir_entry(".", true));
        assert!(is_benign_root_dir_entry("./", true));
        assert!(is_benign_root_dir_entry(".//", true));
        assert!(is_benign_root_dir_entry("././", true));
        assert!(is_benign_root_dir_entry(".\\", true));

        assert!(!is_benign_root_dir_entry(".", false));
        assert!(!is_benign_root_dir_entry("./", false));
        assert!(!is_benign_root_dir_entry("", true));
        assert!(!is_benign_root_dir_entry("/", true));
        assert!(!is_benign_root_dir_entry("/.", true));
        assert!(!is_benign_root_dir_entry("/./", true));
        assert!(!is_benign_root_dir_entry("..", true));
        assert!(!is_benign_root_dir_entry("../", true));
        assert!(!is_benign_root_dir_entry("./../", true));
        assert!(!is_benign_root_dir_entry("./foo", true));
        assert!(!is_benign_root_dir_entry("./foo/", true));
    }
}
