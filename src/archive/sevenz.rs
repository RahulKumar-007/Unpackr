//! Pure-Rust 7-Zip (`.7z`) inspector and single-pass streaming extractor backed by
//! `sevenz-rust2` (Apache-2.0, zero C deps except when optional `zstd` feature is enabled).
//!
//! Safety guarantees:
//! - Never writes destination paths directly to disk; all extraction streams into
//!   caller-owned `Box<dyn Write>` sinks.
//! - `reclaim_supported = false` and `stream_reclaim_supported = false`.
//! - Solid blocks are drained cleanly via `std::io::sink()` when individual entries are skipped.
//! - Supports encrypted headers (`-mhe=on`) and per-file AES-256 encryption detection.

use anyhow::{anyhow, Context, Result};
use sevenz_rust2::{
    ArchiveEntry, ArchiveReader, EncoderMethod, EntryDecision, Error as SzError, Password,
};
use std::fs::File;
use std::io::Write;
use std::path::Path;

use super::entry::{ArchiveEntryMetadata, CompressionMethod, EntryState};
use super::format::ArchiveFormat;
use super::identity::compute_archive_identity;
use super::zip::ArchiveInspection;

const DEFAULT_RECLAIM_BLOCKED_REASON: &str = "7-Zip archives do not support in-place reclamation";
const SEVENZ_UNIX_EXT_FLAG: u32 = 0x8000;

fn build_password(password: Option<&[u8]>) -> Result<Password> {
    match password {
        None => Ok(Password::empty()),
        Some(bytes) => {
            let s = std::str::from_utf8(bytes)
                .map_err(|_| anyhow!("7-Zip password must be valid UTF-8"))?;
            Ok(Password::new(s))
        }
    }
}

fn map_sevenz_error(err: SzError, path: &Path) -> anyhow::Error {
    match err {
        SzError::PasswordRequired => anyhow!(
            "7-Zip archive {:?} is encrypted (header or data); supply a password to inspect or extract",
            path
        ),
        SzError::MaybeBadPassword(io_err) => anyhow!(
            "Invalid password or corrupt encrypted data in 7-Zip archive {:?}: {}",
            path,
            io_err
        ),
        other => anyhow!("Failed to read 7-Zip archive {:?}: {}", path, other),
    }
}

fn normalize_sevenz_attrs(entry: &ArchiveEntry) -> (u32, Option<u32>, bool) {
    if !entry.has_windows_attributes {
        return (0, None, false);
    }
    let attrs = entry.windows_attributes;
    // p7zip / 7-Zip encodes Unix st_mode in the upper 16 bits when bit 15 (0x8000) is set.
    if (attrs & SEVENZ_UNIX_EXT_FLAG) != 0 {
        let mode = (attrs >> 16) & 0xFFFF;
        let is_symlink = (mode & 0o170000) == 0o120000;
        (mode << 16, Some(mode), is_symlink)
    } else {
        (attrs, None, false)
    }
}

fn method_for_entry(reader: &ArchiveReader<File>, entry: &ArchiveEntry) -> CompressionMethod {
    if !entry.has_stream || entry.is_directory {
        return CompressionMethod::Stored;
    }
    let mut methods: Vec<EncoderMethod> = Vec::new();
    if reader
        .file_compression_methods(entry.name(), &mut methods)
        .is_err()
        || methods.is_empty()
    {
        return CompressionMethod::from_sevenz_method("");
    }
    // Prefer the primary non-AES coder label.
    for m in &methods {
        if m.id() != EncoderMethod::ID_AES256_SHA256 {
            return CompressionMethod::from_sevenz_method(encoder_method_label(m.id()));
        }
    }
    CompressionMethod::from_sevenz_method("AES256")
}

fn encoder_method_label(id: &[u8]) -> &'static str {
    if id == EncoderMethod::COPY.id() {
        "Copy"
    } else if id == EncoderMethod::LZMA2.id() {
        "LZMA2"
    } else if id == EncoderMethod::LZMA.id() {
        "LZMA"
    } else if id == EncoderMethod::PPMD.id() {
        "PPMD"
    } else if id == EncoderMethod::BZIP2.id() {
        "BZip2"
    } else if id == EncoderMethod::DEFLATE.id() || id == EncoderMethod::DEFLATE64.id() {
        "Deflate"
    } else if id == EncoderMethod::ID_AES256_SHA256 {
        "AES256"
    } else if id == EncoderMethod::DELTA_FILTER.id() {
        "Delta"
    } else if id == EncoderMethod::BCJ_X86_FILTER.id()
        || id == EncoderMethod::BCJ_ARM_FILTER.id()
        || id == EncoderMethod::BCJ_ARM64_FILTER.id()
        || id == EncoderMethod::BCJ_ARM_THUMB_FILTER.id()
        || id == EncoderMethod::BCJ_IA64_FILTER.id()
        || id == EncoderMethod::BCJ_PPC_FILTER.id()
        || id == EncoderMethod::BCJ_RISCV_FILTER.id()
        || id == EncoderMethod::BCJ_SPARC_FILTER.id()
        || id == EncoderMethod::BCJ2_FILTER.id()
    {
        "BCJ"
    } else if id == [0x04, 0xF7, 0x11, 0x01] {
        "Zstd"
    } else {
        "Other"
    }
}

/// Inspector for 7-Zip (`.7z`) archives.
pub struct SevenZInspector;

impl SevenZInspector {
    /// Inspects a `.7z` archive without decompressing file payloads.
    pub fn inspect(path: &Path) -> Result<ArchiveInspection> {
        Self::inspect_with_password(path, None)
    }

    /// Inspects a `.7z` archive, passing `password` when headers (`-mhe=on`) or entries are encrypted.
    pub fn inspect_with_password(
        path: &Path,
        password: Option<&[u8]>,
    ) -> Result<ArchiveInspection> {
        let file_size = std::fs::metadata(path)
            .with_context(|| format!("Failed to stat 7-Zip archive {:?}", path))?
            .len();
        let identity = compute_archive_identity(path)?;
        let pw = build_password(password)?;
        let has_encrypted_headers = if password.is_some() {
            // Probe without password to accurately report header encryption (`-mhe=on`).
            matches!(
                ArchiveReader::open(path, Password::empty()),
                Err(SzError::PasswordRequired)
            )
        } else {
            false
        };

        let reader = ArchiveReader::open(path, pw).map_err(|e| map_sevenz_error(e, path))?;
        let archive = reader.archive();
        let is_solid = archive.is_solid;

        let mut entries = Vec::with_capacity(archive.files.len());
        let mut total_uncompressed_size = 0u64;
        let mut total_compressed_size = 0u64;

        for (idx, file) in archive.files.iter().enumerate() {
            let (external_attributes, unix_mode, is_symlink) = normalize_sevenz_attrs(file);
            let is_encrypted = has_encrypted_headers || archive.is_file_encrypted(idx);
            let compression_method = method_for_entry(&reader, file);
            let has_crc32 = file.has_crc && !file.is_directory && !is_symlink;
            let crc32 = if has_crc32 { file.crc as u32 } else { 0 };
            let uncompressed_size = if file.is_directory { 0 } else { file.size };
            let compressed_size = file.compressed_size;

            total_uncompressed_size = total_uncompressed_size
                .checked_add(uncompressed_size)
                .ok_or_else(|| anyhow!("7-Zip total uncompressed size overflows u64"))?;
            total_compressed_size = total_compressed_size
                .checked_add(compressed_size)
                .ok_or_else(|| anyhow!("7-Zip total compressed size overflows u64"))?;

            entries.push(ArchiveEntryMetadata {
                index: idx,
                name: file.name.clone(),
                compressed_size,
                uncompressed_size,
                compression_method,
                crc32,
                local_header_offset: 0,
                data_offset: 0,
                is_dir: file.is_directory,
                is_symlink,
                external_attributes,
                general_purpose_flags: if is_encrypted { 1 } else { 0 },
                state: EntryState::Pending,
                is_encrypted,
                has_crc32,
                is_solid_continuation: is_solid && idx > 0 && file.has_stream,
                is_split: false,
                unix_mode,
                reclaimable: false,
                symlink_target: None,
                blake2sp: None,
                header_end_offset: None,
                reclaim_ceiling_offset: None,
            });
        }

        if total_compressed_size == 0 && file_size > 0 {
            total_compressed_size = file_size;
        }

        let reclaim_blocked_reason = if has_encrypted_headers {
            Some(
                "7-Zip archive has encrypted headers (-mhe=on); in-place reclamation is disabled"
                    .to_string(),
            )
        } else if is_solid {
            Some(
                "Solid 7-Zip archives cannot be reclaimed in place (shared compression block)"
                    .to_string(),
            )
        } else {
            Some(DEFAULT_RECLAIM_BLOCKED_REASON.to_string())
        };

        Ok(ArchiveInspection {
            path: path.to_path_buf(),
            file_size,
            identity,
            total_entries: entries.len(),
            total_uncompressed_size,
            total_compressed_size,
            central_directory_offset: file_size,
            central_directory_size: 0,
            is_zip64: false,
            has_overlapping_entries: false,
            entries,
            format: ArchiveFormat::SevenZ,
            is_solid,
            is_multi_volume: false,
            has_encrypted_headers,
            reclaim_supported: false,
            stream_reclaim_supported: false,
            reclaim_blocked_reason,
            volumes: vec![path.to_path_buf()],
            reclaim_ceiling_offset: Some(file_size),
        })
    }
}

/// Decision returned by a caller before streaming a 7-Zip entry payload.
pub enum SevenZEntryDecision {
    /// Stream this entry's uncompressed bytes into the caller-owned sink.
    Extract(Box<dyn Write>),
    /// Skip this entry. On solid blocks, the stream is drained into `std::io::sink()`
    /// so later entries in the same solid block remain decodable.
    Skip,
    /// Stop the extraction pass early (e.g. pause or cancel).
    Stop,
}

/// Outcome of a streaming 7-Zip extraction pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SevenZPassOutcome {
    Complete,
    Stopped,
}

/// Opened 7-Zip session for single-pass streaming extraction into caller-owned `Write` sinks.
pub struct SevenZSession {
    path: std::path::PathBuf,
    password: Option<Vec<u8>>,
    is_solid: bool,
    entry_count: usize,
}

impl Drop for SevenZSession {
    fn drop(&mut self) {
        if let Some(pw) = self.password.as_mut() {
            zeroize::Zeroize::zeroize(pw);
        }
    }
}

impl SevenZSession {
    pub fn is_solid(&self) -> bool {
        self.is_solid
    }

    pub fn entry_count(&self) -> usize {
        self.entry_count
    }

    /// Streams entries sequentially in archive order into caller-owned `Box<dyn Write>` sinks.
    ///
    /// Never writes destination paths directly to disk.
    pub fn extract_pass<F>(&self, mut decide: F) -> Result<SevenZPassOutcome>
    where
        F: FnMut(usize, &str) -> Result<SevenZEntryDecision>,
    {
        let pw = build_password(self.password.as_deref())?;
        let mut reader =
            ArchiveReader::open(&self.path, pw).map_err(|e| map_sevenz_error(e, &self.path))?;
        let is_solid = self.is_solid;
        let mut idx = 0usize;
        let mut stopped = false;

        let res = reader.for_each_entries_with_decision(|entry, entry_reader| {
            let current_idx = idx;
            idx += 1;
            let decision = decide(current_idx, &entry.name)
                .map_err(|e| SzError::Io(std::io::Error::other(e.to_string()), "".into()))?;

            match decision {
                SevenZEntryDecision::Extract(mut sink) => {
                    if !entry.is_directory && entry.has_stream {
                        std::io::copy(entry_reader, &mut sink).map_err(|e| {
                            SzError::Io(
                                e,
                                format!("Failed streaming 7z entry '{}'", entry.name).into(),
                            )
                        })?;
                    }
                    sink.flush().map_err(|e| {
                        SzError::Io(
                            e,
                            format!("Failed flushing sink for 7z entry '{}'", entry.name).into(),
                        )
                    })?;
                    Ok(EntryDecision::Continue)
                }
                SevenZEntryDecision::Skip => {
                    if !entry.is_directory && entry.has_stream {
                        if is_solid {
                            // Drain skipped entry so subsequent entries in the same solid block decode cleanly.
                            std::io::copy(entry_reader, &mut std::io::sink()).map_err(|e| {
                                SzError::Io(
                                    e,
                                    format!("Failed draining 7z entry '{}'", entry.name).into(),
                                )
                            })?;
                            Ok(EntryDecision::Continue)
                        } else {
                            Ok(EntryDecision::SkipBlock)
                        }
                    } else {
                        Ok(EntryDecision::Continue)
                    }
                }
                SevenZEntryDecision::Stop => {
                    stopped = true;
                    Ok(EntryDecision::Stop)
                }
            }
        });

        match res {
            Ok(()) if stopped => Ok(SevenZPassOutcome::Stopped),
            Ok(()) => Ok(SevenZPassOutcome::Complete),
            Err(e) => Err(map_sevenz_error(e, &self.path)),
        }
    }
}

/// High-level streaming 7-Zip extractor facade.
pub struct SevenZExtractor;

impl SevenZExtractor {
    /// Opens a `.7z` archive for single-pass streaming extraction.
    pub fn open(path: &Path, password: Option<&[u8]>) -> Result<SevenZSession> {
        let pw = build_password(password)?;
        let reader = ArchiveReader::open(path, pw).map_err(|e| map_sevenz_error(e, path))?;
        let is_solid = reader.archive().is_solid;
        let entry_count = reader.archive().files.len();
        Ok(SevenZSession {
            path: path.to_path_buf(),
            password: password.map(|b| b.to_vec()),
            is_solid,
            entry_count,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::process::Command;
    use std::sync::{Arc, Mutex};
    use tempfile::tempdir;

    fn has_7z() -> bool {
        Command::new("7z")
            .arg("i")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    fn run_7z(cwd: &Path, args: &[&str]) {
        let out = Command::new("7z")
            .args(args)
            .current_dir(cwd)
            .output()
            .expect("failed to execute 7z");
        assert!(
            out.status.success(),
            "7z {:?} failed:\nstdout: {}\nstderr: {}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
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
    fn test_sevenz_nonsolid_solid_and_skip_extract() {
        if !has_7z() {
            return;
        }
        let dir = tempdir().unwrap();
        let d1 = b"first sevenz payload repeating ".repeat(512);
        let d2 = b"first sevenz payload repeating + second ".repeat(400);
        std::fs::write(dir.path().join("one.bin"), &d1).unwrap();
        std::fs::write(dir.path().join("two.txt"), &d2).unwrap();

        // Non-solid
        let ns_path = dir.path().join("nonsolid.7z");
        run_7z(
            dir.path(),
            &["a", "-ms=off", "nonsolid.7z", "one.bin", "two.txt"],
        );
        let insp = crate::archive::ArchiveInspector::inspect(&ns_path).unwrap();
        assert_eq!(insp.format, ArchiveFormat::SevenZ);
        assert!(!insp.is_solid);
        assert!(!insp.reclaim_supported);
        assert!(!insp.stream_reclaim_supported);
        assert_eq!(insp.total_entries, 2);
        let e1 = insp.entries.iter().find(|e| e.name == "one.bin").unwrap();
        assert!(e1.has_crc32);
        assert_eq!(e1.crc32, crc32fast::hash(&d1));
        assert!(e1.compression_method.is_supported_in_build());

        // Solid: skip entry 0, extract entry 1 (drains entry 0 cleanly)
        let s_path = dir.path().join("solid.7z");
        run_7z(
            dir.path(),
            &["a", "-ms=on", "solid.7z", "one.bin", "two.txt"],
        );
        let insp_s = SevenZInspector::inspect(&s_path).unwrap();
        assert!(insp_s.is_solid);
        assert!(!insp_s.reclaim_supported);
        let session = SevenZExtractor::open(&s_path, None).unwrap();
        type CapturedMap = Arc<Mutex<HashMap<String, Arc<Mutex<Vec<u8>>>>>>;
        let got: CapturedMap = Arc::new(Mutex::new(HashMap::new()));
        let outcome = session
            .extract_pass(|_, name| {
                if name == "two.txt" {
                    let b = Arc::new(Mutex::new(Vec::new()));
                    got.lock().unwrap().insert(name.to_string(), Arc::clone(&b));
                    Ok(SevenZEntryDecision::Extract(Box::new(SharedBuf(b))))
                } else {
                    Ok(SevenZEntryDecision::Skip)
                }
            })
            .unwrap();
        assert_eq!(outcome, SevenZPassOutcome::Complete);
        assert_eq!(*got.lock().unwrap()["two.txt"].lock().unwrap(), d2);
    }

    #[test]
    fn test_sevenz_encrypted_data_and_headers() {
        if !has_7z() {
            return;
        }
        let dir = tempdir().unwrap();
        let payload = b"top secret 7z content ".repeat(128);
        std::fs::write(dir.path().join("secret.txt"), &payload).unwrap();

        // Data-encrypted (-p)
        let p_path = dir.path().join("enc_data.7z");
        run_7z(
            dir.path(),
            &["a", "-psecret123", "enc_data.7z", "secret.txt"],
        );
        let insp_p = SevenZInspector::inspect(&p_path).unwrap();
        assert!(!insp_p.has_encrypted_headers);
        assert!(insp_p.entries[0].is_encrypted());
        assert!(!insp_p.reclaim_supported);

        let buf = Arc::new(Mutex::new(Vec::new()));
        let session = SevenZExtractor::open(&p_path, Some(b"secret123")).unwrap();
        session
            .extract_pass(|_, _| {
                Ok(SevenZEntryDecision::Extract(Box::new(SharedBuf(
                    Arc::clone(&buf),
                ))))
            })
            .unwrap();
        assert_eq!(*buf.lock().unwrap(), payload);

        // Wrong password must fail
        let bad_buf = Arc::new(Mutex::new(Vec::new()));
        let bad_session = SevenZExtractor::open(&p_path, Some(b"wrong")).unwrap();
        assert!(bad_session
            .extract_pass(|_, _| Ok(SevenZEntryDecision::Extract(Box::new(SharedBuf(
                Arc::clone(&bad_buf)
            )))))
            .is_err());

        // Header-encrypted (-mhe=on)
        let mhe_path = dir.path().join("enc_headers.7z");
        run_7z(
            dir.path(),
            &[
                "a",
                "-psecret123",
                "-mhe=on",
                "enc_headers.7z",
                "secret.txt",
            ],
        );
        assert!(SevenZInspector::inspect(&mhe_path).is_err());
        let insp_mhe =
            SevenZInspector::inspect_with_password(&mhe_path, Some(b"secret123")).unwrap();
        assert!(insp_mhe.has_encrypted_headers);
        assert!(insp_mhe.entries[0].is_encrypted());
        assert!(!insp_mhe.reclaim_supported);

        let mhe_buf = Arc::new(Mutex::new(Vec::new()));
        let mhe_session = SevenZExtractor::open(&mhe_path, Some(b"secret123")).unwrap();
        mhe_session
            .extract_pass(|_, _| {
                Ok(SevenZEntryDecision::Extract(Box::new(SharedBuf(
                    Arc::clone(&mhe_buf),
                ))))
            })
            .unwrap();
        assert_eq!(*mhe_buf.lock().unwrap(), payload);
    }
}
