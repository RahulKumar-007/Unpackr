use anyhow::{bail, Context, Result};
use crc32fast::Hasher;
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::archive::{
    compute_archive_identity, compute_multivolume_identity, ArchiveInspector, EntryState,
    ZipArchiveInspection, ZipInspector,
};
use crate::reclamation::ReclaimMode;
use crate::state::manifest::ExtractionManifest;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReconciliationSummary {
    pub orphaned_tmp_files_removed: usize,
    pub interrupted_entries_reset: usize,
    pub recovered_verified_entries: usize,
    pub missing_verified_reset: usize,
    pub failed_retried: usize,
    pub pending_entries: usize,
}

pub struct StateTracker {
    pub manifest: ExtractionManifest,
    pub manifest_path: PathBuf,
    pub manifest_needs_save: bool,
    dirty_count: usize,
    last_checkpoint: std::time::Instant,
}

#[derive(Debug, Clone)]
pub struct VerificationFailure {
    pub entry_name: String,
    pub path: PathBuf,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyProgress {
    pub entry_index: usize,
    pub total_entries: usize,
    pub current_entry_name: String,
    pub bytes_verified: u64,
    pub total_bytes: u64,
    pub passed_count: usize,
    pub failed_count: usize,
    pub elapsed_secs: f64,
}

impl StateTracker {
    pub fn new(manifest: ExtractionManifest, manifest_path: PathBuf) -> Self {
        Self {
            manifest,
            manifest_path,
            manifest_needs_save: false,
            dirty_count: 0,
            last_checkpoint: std::time::Instant::now(),
        }
    }

    /// Loads an existing tracker from a manifest file.
    pub fn load_from_file(manifest_path: &Path) -> Result<Self> {
        let manifest = ExtractionManifest::load(manifest_path)?;
        Ok(Self::new(manifest, manifest_path.to_path_buf()))
    }

    /// Verifies that the source archive on disk still matches the cryptographic
    /// identity stored in the manifest. Returns cached inspection if metadata was parsed.
    pub fn verify_archive_identity_with_inspection(
        &self,
        current_archive_path: &Path,
    ) -> Result<Option<ZipArchiveInspection>> {
        self.verify_archive_identity_with_password(current_archive_path, None)
    }

    /// Verifies archive identity, passing an optional `password` when re-inspecting
    /// reclaimed archives whose headers are encrypted (e.g. RAR `-hp`).
    pub fn verify_archive_identity_with_password(
        &self,
        current_archive_path: &Path,
        password: Option<&[u8]>,
    ) -> Result<Option<ZipArchiveInspection>> {
        let format = self.manifest.archive.format;
        if format.is_tar() || format.is_sevenz() {
            let reclaimed = self.manifest.reclaimed_count();
            if reclaimed > 0 {
                bail!(
                    "Archive format {} is read-only and does not support reclamation, but manifest reports {} reclaimed entries",
                    format.display_name(),
                    reclaimed
                );
            }

            let metadata = std::fs::metadata(current_archive_path).with_context(|| {
                format!("Failed to read metadata for {:?}", current_archive_path)
            })?;
            if metadata.len() != self.manifest.archive.size {
                bail!(
                    "Archive size mismatch! Expected: {} bytes, Current: {} bytes",
                    self.manifest.archive.size,
                    metadata.len()
                );
            }

            let current_identity =
                compute_archive_identity(current_archive_path).with_context(|| {
                    format!("Failed to compute identity for {:?}", current_archive_path)
                })?;
            if current_identity != self.manifest.archive.identity {
                bail!(
                    "Archive identity mismatch!\nExpected: {}\nCurrent:  {}\nThe archive file appears to have been modified or replaced.",
                    self.manifest.archive.identity,
                    current_identity
                );
            }
            return Ok(None);
        }

        let is_tail_truncated = self.manifest.reclaim_mode == Some(ReclaimMode::TailTruncate)
            && (self.manifest.tail_truncated_offset.is_some()
                || self.manifest.reclaimed_count() > 0);
        if is_tail_truncated {
            let all_reclaimed = !self.manifest.entries.is_empty()
                && self.manifest.reclaimed_count() == self.manifest.entries.len();
            let all_reclaimable_done = self.manifest.reclaimed_count() > 0
                && self.manifest.entries.values().all(|e| {
                    matches!(e.state, EntryState::Reclaimed | EntryState::Skipped)
                        || (!e.reclaimable && matches!(e.state, EntryState::Verified))
                });

            let metadata = match std::fs::metadata(current_archive_path) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    if (all_reclaimed || all_reclaimable_done)
                        && matches!(self.manifest.tail_truncated_offset, None | Some(0))
                    {
                        return Ok(None);
                    }
                    return Err(e).with_context(|| {
                        format!("Failed to read metadata for {:?}", current_archive_path)
                    });
                }
                Err(e) => {
                    return Err(e).with_context(|| {
                        format!("Failed to read metadata for {:?}", current_archive_path)
                    });
                }
            };

            let current_len = metadata.len();
            if current_len > self.manifest.archive.size {
                bail!(
                    "Archive size mismatch! Tail-truncated archive grew past original size {} bytes (current: {} bytes)",
                    self.manifest.archive.size,
                    current_len
                );
            }
            if let Some(expected) = self.manifest.tail_truncated_offset {
                if current_len != expected {
                    bail!(
                        "Archive size mismatch! Expected tail-truncated length: {} bytes, Current: {} bytes",
                        expected,
                        current_len
                    );
                }
            }
            return Ok(None);
        }

        let is_rar = format.is_rar();
        let is_multi_volume_rar = is_rar
            && self.manifest.archive.is_multi_volume
            && !self.manifest.archive.volumes.is_empty();

        if is_multi_volume_rar {
            let mut total_size = 0u64;
            for vol in &self.manifest.archive.volumes {
                let vol_meta = std::fs::metadata(vol)
                    .with_context(|| format!("Failed to read metadata for volume {:?}", vol))?;
                total_size = total_size.checked_add(vol_meta.len()).ok_or_else(|| {
                    anyhow::anyhow!("Total multi-volume archive size overflows u64")
                })?;
            }
            if total_size != self.manifest.archive.size {
                bail!(
                    "Archive size mismatch! Expected: {} bytes, Current: {} bytes",
                    self.manifest.archive.size,
                    total_size
                );
            }
        } else {
            let metadata = std::fs::metadata(current_archive_path).with_context(|| {
                format!("Failed to read metadata for {:?}", current_archive_path)
            })?;

            if metadata.len() != self.manifest.archive.size {
                bail!(
                    "Archive size mismatch! Expected: {} bytes, Current: {} bytes",
                    self.manifest.archive.size,
                    metadata.len()
                );
            }
        }

        // If no entries have been reclaimed or partially hole-punched yet,
        // the archive must match the exact initial hash.
        let has_any_punch = self
            .manifest
            .entries
            .values()
            .any(|e| e.last_punched_offset.is_some());
        if self.manifest.reclaimed_count() == 0 && !has_any_punch {
            let current_identity = if is_multi_volume_rar {
                compute_multivolume_identity(&self.manifest.archive.volumes).with_context(|| {
                    format!(
                        "Failed to compute multi-volume identity for {:?}",
                        self.manifest.archive.volumes
                    )
                })?
            } else {
                compute_archive_identity(current_archive_path).with_context(|| {
                    format!("Failed to compute identity for {:?}", current_archive_path)
                })?
            };

            if current_identity != self.manifest.archive.identity {
                bail!(
                    "Archive identity mismatch!\nExpected: {}\nCurrent:  {}\nThe archive file appears to have been modified or replaced.",
                    self.manifest.archive.identity,
                    current_identity
                );
            }
            return Ok(None);
        }

        // If entries have already been reclaimed, in-place hole punching has legally altered
        // the payload blocks and filesystem mtime. We verify structural archive identity.
        if is_rar {
            let inspection =
                ArchiveInspector::inspect_with_password(current_archive_path, password)
                    .with_context(|| "Failed to inspect headers of reclaimed RAR archive")?;

            if inspection.format != self.manifest.archive.format {
                bail!(
                    "Archive format mismatch! Expected {:?}, found {:?}",
                    self.manifest.archive.format,
                    inspection.format
                );
            }

            if inspection.entries.len() != self.manifest.entries.len() {
                bail!(
                    "Archive entry count mismatch! Manifest has {}, archive has {}",
                    self.manifest.entries.len(),
                    inspection.entries.len()
                );
            }

            for entry in &inspection.entries {
                let record = match self.manifest.entries.get(&entry.name) {
                    Some(r) => r,
                    None => bail!("Archive contains unexpected entry: {}", entry.name),
                };
                if record.uncompressed_size != entry.uncompressed_size
                    || record.has_crc32 != entry.has_crc32
                    || (record.has_crc32 && record.crc32 != entry.crc32)
                {
                    bail!("Entry metadata mismatch for: {}", entry.name);
                }
            }

            return Ok(Some(inspection));
        }

        // ZIP: 1. Central directory entries must match all manifest records
        let inspection = ZipInspector::inspect(current_archive_path)
            .with_context(|| "Failed to parse Central Directory of reclaimed archive")?;

        if inspection.entries.len() != self.manifest.entries.len() {
            bail!(
                "Archive entry count mismatch! Manifest has {}, archive has {}",
                self.manifest.entries.len(),
                inspection.entries.len()
            );
        }

        for entry in &inspection.entries {
            let record = match self.manifest.entries.get(&entry.name) {
                Some(r) => r,
                None => bail!("Archive contains unexpected entry: {}", entry.name),
            };
            if record.crc32 != entry.crc32 || record.uncompressed_size != entry.uncompressed_size {
                bail!("Entry metadata mismatch for: {}", entry.name);
            }
        }

        // 2. Local file headers must have valid signatures
        use std::io::{Seek, SeekFrom};
        let mut file = File::open(current_archive_path)?;
        let mut sig = [0u8; 4];
        for (name, record) in &self.manifest.entries {
            file.seek(SeekFrom::Start(record.local_header_offset))?;
            file.read_exact(&mut sig)?;
            if u32::from_le_bytes(sig) != 0x04034b50 {
                bail!("Corrupted local file header for entry: {}", name);
            }
        }

        Ok(Some(inspection))
    }

    /// Verifies that the source archive on disk still matches the cryptographic
    /// identity stored in the manifest.
    pub fn verify_archive_identity(&self, current_archive_path: &Path) -> Result<()> {
        self.verify_archive_identity_with_inspection(current_archive_path)
            .map(|_| ())
    }

    pub fn set_entry_extracting(&mut self, name: &str) {
        if let Some(record) = self.manifest.entries.get_mut(name) {
            record.state = EntryState::Extracting;
            self.touch();
            self.manifest_needs_save = true;
        }
    }

    pub fn set_entry_last_punched_offset(&mut self, name: &str, offset: u64) {
        if let Some(record) = self.manifest.entries.get_mut(name) {
            record.last_punched_offset = Some(offset);
            self.touch();
            self.manifest_needs_save = true;
        }
    }

    pub fn set_reclaim_mode(&mut self, mode: ReclaimMode) {
        self.manifest.reclaim_mode = Some(mode);
        self.touch();
        self.manifest_needs_save = true;
    }

    pub fn set_tail_truncated_offset(&mut self, offset: u64) {
        self.manifest.set_tail_truncated_offset(offset);
        self.manifest_needs_save = true;
    }

    pub fn set_entry_blake3(&mut self, name: &str, blake3_hex: impl AsRef<str>) {
        if let Some(record) = self.manifest.entries.get_mut(name) {
            record.blake3 = Some(blake3_hex.as_ref().to_ascii_lowercase());
            self.touch();
            self.manifest_needs_save = true;
        }
    }

    pub fn set_entry_symlink_target(&mut self, name: &str, target: impl Into<String>) {
        if let Some(record) = self.manifest.entries.get_mut(name) {
            record.is_symlink = true;
            record.symlink_target = Some(target.into());
            self.touch();
            self.manifest_needs_save = true;
        }
    }

    pub fn set_entry_extracted(&mut self, name: &str) {
        if let Some(record) = self.manifest.entries.get_mut(name) {
            record.state = EntryState::Extracted;
            self.touch();
        }
    }

    /// Atomically records both verified and reclaimed status for an entry (P1-02).
    /// Batches manifest persistence using checkpoint intervals (P1-01).
    pub fn set_entry_verified_and_reclaimed(
        &mut self,
        name: &str,
        output_path: PathBuf,
        reclaimed: bool,
    ) -> Result<()> {
        if let Some(record) = self.manifest.entries.get_mut(name) {
            record.state = if reclaimed {
                EntryState::Reclaimed
            } else {
                EntryState::Verified
            };
            record.output_path = Some(output_path);
            self.touch();
            self.manifest_needs_save = true;
            self.dirty_count += 1;
        }
        self.save_checkpoint_if_needed(false)?;
        Ok(())
    }

    fn persist_manifest(&self) -> Result<()> {
        self.manifest.save_atomic(&self.manifest_path)?;
        if let Some(global_dir) = crate::state::job::global_jobs_dir() {
            let global_manifest_path = global_dir.join(&self.manifest.job_id).join("manifest.json");
            if global_manifest_path != self.manifest_path && global_manifest_path.exists() {
                let _ = self.manifest.save_atomic(&global_manifest_path);
            }
        }
        Ok(())
    }

    /// Checkpoints the manifest to disk if threshold of entries (100) or time (5s) is reached,
    /// or if force is true.
    pub fn save_checkpoint_if_needed(&mut self, force: bool) -> Result<()> {
        if !self.manifest_needs_save {
            return Ok(());
        }

        let should_save = force
            || self.dirty_count >= 100
            || self.last_checkpoint.elapsed() >= std::time::Duration::from_secs(5);

        if should_save {
            self.persist_manifest()?;
            self.manifest_needs_save = false;
            self.dirty_count = 0;
            self.last_checkpoint = std::time::Instant::now();
        }
        Ok(())
    }

    /// Explicitly flushes any pending manifest changes to disk.
    pub fn flush(&mut self) -> Result<()> {
        self.save_checkpoint_if_needed(true)
    }

    pub fn set_entry_verified(&mut self, name: &str, output_path: PathBuf) -> Result<()> {
        if let Some(record) = self.manifest.entries.get_mut(name) {
            record.state = EntryState::Verified;
            record.output_path = Some(output_path);
            self.touch();
            self.manifest_needs_save = true;
            self.persist_manifest()?;
            self.manifest_needs_save = false;
            self.dirty_count = 0;
        }
        Ok(())
    }

    pub fn set_entry_reclaimed(&mut self, name: &str) -> Result<()> {
        if let Some(record) = self.manifest.entries.get_mut(name) {
            record.state = EntryState::Reclaimed;
            self.touch();
            self.manifest_needs_save = true;
            self.persist_manifest()?;
            self.manifest_needs_save = false;
            self.dirty_count = 0;
        }
        Ok(())
    }

    pub fn set_entry_skipped(&mut self, name: &str, output_path: PathBuf) -> Result<()> {
        if let Some(record) = self.manifest.entries.get_mut(name) {
            record.state = EntryState::Skipped;
            record.output_path = Some(output_path);
            self.touch();
            self.manifest_needs_save = true;
            self.dirty_count += 1;
        }
        self.save_checkpoint_if_needed(false)?;
        Ok(())
    }

    pub fn set_entry_failed(&mut self, name: &str, reason: String) -> Result<()> {
        if let Some(record) = self.manifest.entries.get_mut(name) {
            record.state = EntryState::Failed(reason);
            self.touch();
            self.manifest_needs_save = true;
            self.persist_manifest()?;
            self.manifest_needs_save = false;
            self.dirty_count = 0;
        }
        Ok(())
    }

    fn touch(&mut self) {
        self.manifest.updated_at_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
    }

    /// Verifies all previously extracted files on disk against their manifest sizes,
    /// CRC-32 (when `has_crc32` is true), and BLAKE3 (when recorded).
    pub fn verify_extracted_output(&self) -> Vec<VerificationFailure> {
        self.verify_extracted_output_with_progress(|_| {})
    }

    /// Verifies all previously extracted files with streaming progress callbacks.
    pub fn verify_extracted_output_with_progress<F: FnMut(VerifyProgress)>(
        &self,
        mut on_progress: F,
    ) -> Vec<VerificationFailure> {
        let mut failures = Vec::new();
        let start = std::time::Instant::now();
        let total_entries = self
            .manifest
            .entries
            .values()
            .filter(|r| matches!(r.state, EntryState::Verified | EntryState::Reclaimed))
            .count();
        let total_bytes: u64 = self
            .manifest
            .entries
            .values()
            .filter(|r| {
                matches!(r.state, EntryState::Verified | EntryState::Reclaimed)
                    && !r.is_dir
                    && !r.is_symlink
            })
            .map(|r| r.uncompressed_size)
            .sum();

        let mut entry_index = 0usize;
        let mut passed_count = 0usize;
        let mut bytes_verified = 0u64;

        for (name, record) in &self.manifest.entries {
            if !matches!(record.state, EntryState::Verified | EntryState::Reclaimed) {
                continue;
            }
            entry_index += 1;

            let output_path = match &record.output_path {
                Some(p) => p,
                None => {
                    failures.push(VerificationFailure {
                        entry_name: name.clone(),
                        path: PathBuf::new(),
                        reason: "Manifest marked entry as verified but output_path is missing"
                            .to_string(),
                    });
                    on_progress(VerifyProgress {
                        entry_index,
                        total_entries,
                        current_entry_name: name.clone(),
                        bytes_verified,
                        total_bytes,
                        passed_count,
                        failed_count: failures.len(),
                        elapsed_secs: start.elapsed().as_secs_f64(),
                    });
                    continue;
                }
            };

            if record.is_dir {
                if !output_path.is_dir() {
                    failures.push(VerificationFailure {
                        entry_name: name.clone(),
                        path: output_path.clone(),
                        reason: "Directory does not exist on disk".to_string(),
                    });
                } else {
                    passed_count += 1;
                }
                on_progress(VerifyProgress {
                    entry_index,
                    total_entries,
                    current_entry_name: name.clone(),
                    bytes_verified,
                    total_bytes,
                    passed_count,
                    failed_count: failures.len(),
                    elapsed_secs: start.elapsed().as_secs_f64(),
                });
                continue;
            }

            if record.is_symlink {
                match std::fs::symlink_metadata(output_path) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        match std::fs::read_link(output_path) {
                            Ok(actual_target) => {
                                if let Some(expected_target) = record.symlink_target.as_deref() {
                                    if actual_target.as_os_str()
                                        == std::ffi::OsStr::new(expected_target)
                                    {
                                        passed_count += 1;
                                    } else {
                                        failures.push(VerificationFailure {
                                            entry_name: name.clone(),
                                            path: output_path.clone(),
                                            reason: format!(
                                                "Symlink target mismatch (disk: {:?}, expected: {:?})",
                                                actual_target, expected_target
                                            ),
                                        });
                                    }
                                } else {
                                    passed_count += 1;
                                }
                            }
                            Err(e) => {
                                failures.push(VerificationFailure {
                                    entry_name: name.clone(),
                                    path: output_path.clone(),
                                    reason: format!("Failed to read symlink target: {}", e),
                                });
                            }
                        }
                    }
                    Ok(_) => {
                        failures.push(VerificationFailure {
                            entry_name: name.clone(),
                            path: output_path.clone(),
                            reason: "Expected symlink on disk, found non-symlink".to_string(),
                        });
                    }
                    Err(_) => {
                        failures.push(VerificationFailure {
                            entry_name: name.clone(),
                            path: output_path.clone(),
                            reason: "Symlink does not exist on disk".to_string(),
                        });
                    }
                }
                on_progress(VerifyProgress {
                    entry_index,
                    total_entries,
                    current_entry_name: name.clone(),
                    bytes_verified,
                    total_bytes,
                    passed_count,
                    failed_count: failures.len(),
                    elapsed_secs: start.elapsed().as_secs_f64(),
                });
                continue;
            }

            match std::fs::symlink_metadata(output_path) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    failures.push(VerificationFailure {
                        entry_name: name.clone(),
                        path: output_path.clone(),
                        reason: "Expected regular file on disk, found symlink".to_string(),
                    });
                    on_progress(VerifyProgress {
                        entry_index,
                        total_entries,
                        current_entry_name: name.clone(),
                        bytes_verified,
                        total_bytes,
                        passed_count,
                        failed_count: failures.len(),
                        elapsed_secs: start.elapsed().as_secs_f64(),
                    });
                    continue;
                }
                Ok(meta) if meta.file_type().is_file() => {}
                _ => {
                    failures.push(VerificationFailure {
                        entry_name: name.clone(),
                        path: output_path.clone(),
                        reason: "File does not exist on disk".to_string(),
                    });
                    on_progress(VerifyProgress {
                        entry_index,
                        total_entries,
                        current_entry_name: name.clone(),
                        bytes_verified,
                        total_bytes,
                        passed_count,
                        failed_count: failures.len(),
                        elapsed_secs: start.elapsed().as_secs_f64(),
                    });
                    continue;
                }
            }

            // Stream file to verify size, CRC-32 (when present), and BLAKE3 (when present)
            match File::open(output_path) {
                Err(e) => {
                    failures.push(VerificationFailure {
                        entry_name: name.clone(),
                        path: output_path.clone(),
                        reason: format!("Failed to open file: {}", e),
                    });
                }
                Ok(file) => {
                    let mut reader = BufReader::with_capacity(256 * 1024, file);
                    let mut crc_hasher = record.has_crc32.then(Hasher::new);
                    let mut blake3_hasher = record.blake3.as_deref().map(|_| blake3::Hasher::new());
                    let mut total_file_bytes = 0u64;
                    let mut since_emit = 0u64;
                    let mut buf = vec![0u8; 256 * 1024];

                    let mut io_error = false;
                    loop {
                        match reader.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => {
                                if let Some(h) = crc_hasher.as_mut() {
                                    h.update(&buf[..n]);
                                }
                                if let Some(h) = blake3_hasher.as_mut() {
                                    h.update(&buf[..n]);
                                }
                                total_file_bytes += n as u64;
                                bytes_verified = bytes_verified.saturating_add(n as u64);
                                since_emit += n as u64;
                                if since_emit >= 4 * 1024 * 1024 {
                                    since_emit = 0;
                                    on_progress(VerifyProgress {
                                        entry_index,
                                        total_entries,
                                        current_entry_name: name.clone(),
                                        bytes_verified,
                                        total_bytes,
                                        passed_count,
                                        failed_count: failures.len(),
                                        elapsed_secs: start.elapsed().as_secs_f64(),
                                    });
                                }
                            }
                            Err(e) => {
                                failures.push(VerificationFailure {
                                    entry_name: name.clone(),
                                    path: output_path.clone(),
                                    reason: format!("I/O read error during verification: {}", e),
                                });
                                io_error = true;
                                break;
                            }
                        }
                    }

                    if !io_error {
                        if total_file_bytes != record.uncompressed_size {
                            failures.push(VerificationFailure {
                                entry_name: name.clone(),
                                path: output_path.clone(),
                                reason: format!(
                                    "File size mismatch (disk: {} B, expected: {} B)",
                                    total_file_bytes, record.uncompressed_size
                                ),
                            });
                        } else {
                            let mut entry_failed = false;
                            if let Some(h) = crc_hasher {
                                let computed_crc = h.finalize();
                                if computed_crc != record.crc32 {
                                    failures.push(VerificationFailure {
                                        entry_name: name.clone(),
                                        path: output_path.clone(),
                                        reason: format!(
                                            "CRC-32 mismatch (disk: 0x{:08X}, expected: 0x{:08X})",
                                            computed_crc, record.crc32
                                        ),
                                    });
                                    entry_failed = true;
                                }
                            }
                            if !entry_failed {
                                if let (Some(h), Some(expected_b3)) =
                                    (blake3_hasher, record.blake3.as_deref())
                                {
                                    let computed_b3 = h.finalize().to_hex();
                                    if !computed_b3.as_str().eq_ignore_ascii_case(expected_b3) {
                                        failures.push(VerificationFailure {
                                            entry_name: name.clone(),
                                            path: output_path.clone(),
                                            reason: format!(
                                                "BLAKE3 mismatch (disk: {}, expected: {})",
                                                computed_b3, expected_b3
                                            ),
                                        });
                                        entry_failed = true;
                                    }
                                }
                            }
                            if !entry_failed {
                                passed_count += 1;
                            }
                        }
                    }
                }
            }

            on_progress(VerifyProgress {
                entry_index,
                total_entries,
                current_entry_name: name.clone(),
                bytes_verified,
                total_bytes,
                passed_count,
                failed_count: failures.len(),
                elapsed_secs: start.elapsed().as_secs_f64(),
            });
        }

        failures
    }

    /// Reconciles state after a crash or interruption, cleaning up orphaned temporary files
    /// and reconciling in-flight entries against actual disk contents.
    pub fn reconcile_and_clean(
        &mut self,
        retry_failed: bool,
        verify_existing: bool,
    ) -> Result<ReconciliationSummary> {
        let mut summary = ReconciliationSummary {
            orphaned_tmp_files_removed: 0,
            interrupted_entries_reset: 0,
            recovered_verified_entries: 0,
            missing_verified_reset: 0,
            failed_retried: 0,
            pending_entries: 0,
        };

        // 1. Scan and remove orphaned temporary files in destination directory
        let orphaned = find_orphaned_temp_files(&self.manifest.destination);
        for tmp_path in orphaned {
            if std::fs::remove_file(&tmp_path).is_ok() {
                summary.orphaned_tmp_files_removed += 1;
            }
        }

        // 2. Reconcile entries against actual filesystem state
        let dest = self.manifest.destination.clone();
        for (name, record) in &mut self.manifest.entries {
            let expected_path = record
                .output_path
                .clone()
                .unwrap_or_else(|| dest.join(name));

            match &record.state {
                EntryState::Extracting | EntryState::Extracted => {
                    // Crashed during extraction or before rename
                    if record.is_dir {
                        if expected_path.is_dir() {
                            record.state = EntryState::Verified;
                            record.output_path = Some(expected_path);
                            summary.recovered_verified_entries += 1;
                        } else {
                            record.state = EntryState::Pending;
                            record.output_path = None;
                            summary.interrupted_entries_reset += 1;
                        }
                    } else if record.is_symlink {
                        let matches = verify_symlink_entry(
                            &expected_path,
                            record.symlink_target.as_deref(),
                            true,
                        );
                        if matches {
                            record.state = EntryState::Verified;
                            record.output_path = Some(expected_path);
                            summary.recovered_verified_entries += 1;
                        } else {
                            let _ = std::fs::remove_file(&expected_path);
                            record.state = EntryState::Pending;
                            record.output_path = None;
                            summary.interrupted_entries_reset += 1;
                        }
                    } else if expected_path.is_file() {
                        let has_checksum = record.has_crc32 || record.blake3.is_some();
                        match has_checksum
                            .then(|| {
                                verify_single_file_with_hashes(
                                    &expected_path,
                                    record.uncompressed_size,
                                    record.has_crc32,
                                    record.crc32,
                                    record.blake3.as_deref(),
                                )
                            })
                            .transpose()
                        {
                            Ok(Some(true)) => {
                                record.state = EntryState::Verified;
                                record.output_path = Some(expected_path);
                                summary.recovered_verified_entries += 1;
                            }
                            _ => {
                                let _ = std::fs::remove_file(&expected_path);
                                record.state = EntryState::Pending;
                                record.output_path = None;
                                summary.interrupted_entries_reset += 1;
                            }
                        }
                    } else {
                        record.state = EntryState::Pending;
                        record.output_path = None;
                        summary.interrupted_entries_reset += 1;
                    }
                }
                EntryState::Verified => {
                    let exists = if record.is_dir {
                        expected_path.is_dir()
                    } else if record.is_symlink {
                        std::fs::symlink_metadata(&expected_path)
                            .map(|m| m.file_type().is_symlink())
                            .unwrap_or(false)
                    } else {
                        std::fs::symlink_metadata(&expected_path)
                            .map(|m| m.file_type().is_file())
                            .unwrap_or(false)
                    };

                    if !exists {
                        record.state = EntryState::Pending;
                        record.output_path = None;
                        summary.missing_verified_reset += 1;
                    } else if verify_existing && record.is_symlink {
                        if !verify_symlink_entry(
                            &expected_path,
                            record.symlink_target.as_deref(),
                            false,
                        ) {
                            let _ = std::fs::remove_file(&expected_path);
                            record.state = EntryState::Pending;
                            record.output_path = None;
                            summary.missing_verified_reset += 1;
                        }
                    } else if verify_existing && !record.is_dir {
                        match verify_single_file_with_hashes(
                            &expected_path,
                            record.uncompressed_size,
                            record.has_crc32,
                            record.crc32,
                            record.blake3.as_deref(),
                        ) {
                            Ok(true) => {}
                            _ => {
                                let _ = std::fs::remove_file(&expected_path);
                                record.state = EntryState::Pending;
                                record.output_path = None;
                                summary.missing_verified_reset += 1;
                            }
                        }
                    }
                }
                EntryState::Failed(_) => {
                    if retry_failed {
                        record.state = EntryState::Pending;
                        record.output_path = None;
                        summary.failed_retried += 1;
                    }
                }
                EntryState::Pending => {
                    // Check if file already exists and matches expected checksum/size
                    // (e.g. process was killed right after rename but before manifest was flushed)
                    if record.is_dir {
                        if expected_path.is_dir() {
                            record.state = EntryState::Verified;
                            record.output_path = Some(expected_path);
                            summary.recovered_verified_entries += 1;
                        }
                    } else if record.is_symlink {
                        if verify_symlink_entry(
                            &expected_path,
                            record.symlink_target.as_deref(),
                            true,
                        ) {
                            record.state = EntryState::Verified;
                            record.output_path = Some(expected_path);
                            summary.recovered_verified_entries += 1;
                        }
                    } else if (record.has_crc32 || record.blake3.is_some())
                        && expected_path.is_file()
                    {
                        if let Ok(true) = verify_single_file_with_hashes(
                            &expected_path,
                            record.uncompressed_size,
                            record.has_crc32,
                            record.crc32,
                            record.blake3.as_deref(),
                        ) {
                            record.state = EntryState::Verified;
                            record.output_path = Some(expected_path);
                            summary.recovered_verified_entries += 1;
                        }
                    }
                }
                EntryState::Skipped | EntryState::Reclaimed => {}
            }
        }

        summary.pending_entries = self.manifest.pending_count();
        self.touch();
        self.persist_manifest()?;

        Ok(summary)
    }

    /// Cancels the extraction job, cleaning up all orphaned temp files and marking incomplete entries as failed.
    pub fn cancel(&mut self) -> Result<usize> {
        let orphaned = find_orphaned_temp_files(&self.manifest.destination);
        for tmp_path in orphaned {
            let _ = std::fs::remove_file(&tmp_path);
        }

        let mut cancelled_count = 0;
        for record in self.manifest.entries.values_mut() {
            if matches!(
                record.state,
                EntryState::Extracting | EntryState::Extracted | EntryState::Pending
            ) {
                record.state = EntryState::Failed("Extraction cancelled by user".to_string());
                cancelled_count += 1;
            }
        }

        self.touch();
        self.persist_manifest()?;
        Ok(cancelled_count)
    }
}

/// Recursively discovers any orphaned temporary files created by Unpackr (`.*.unpackr_tmp_*` and `.manifest_*.tmp`).
pub fn find_orphaned_temp_files(dir: &Path) -> Vec<PathBuf> {
    let mut temp_files = Vec::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                let file_name = entry.file_name();
                let name_str = file_name.to_string_lossy();
                if name_str == ".unpackr" {
                    if let Ok(sub_entries) = std::fs::read_dir(&path) {
                        for sub_entry in sub_entries.flatten() {
                            let sub_path = sub_entry.path();
                            let s = sub_entry.file_name();
                            let s_str = s.to_string_lossy();
                            if s_str.starts_with(".manifest_") && s_str.ends_with(".tmp") {
                                temp_files.push(sub_path);
                            }
                        }
                    }
                } else {
                    temp_files.extend(find_orphaned_temp_files(&path));
                }
            } else if path.is_file() {
                let file_name = entry.file_name();
                let name_str = file_name.to_string_lossy();
                if name_str.starts_with('.') && name_str.contains(".unpackr_tmp_") {
                    temp_files.push(path);
                }
            }
        }
    }
    temp_files
}

fn verify_symlink_entry(
    path: &Path,
    expected_target: Option<&str>,
    require_expected_target: bool,
) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.file_type().is_symlink() {
        return false;
    }
    let Ok(actual_target) = std::fs::read_link(path) else {
        return false;
    };
    match expected_target {
        Some(expected) => actual_target.as_os_str() == std::ffi::OsStr::new(expected),
        None => !require_expected_target,
    }
}

/// Helper to verify a single regular file's size and CRC-32 in streaming chunks.
///
/// Does not follow symlinks or read directories as regular files.
pub fn verify_single_file(path: &Path, expected_size: u64, expected_crc: u32) -> Result<bool> {
    verify_single_file_with_hashes(path, expected_size, true, expected_crc, None)
}

/// Verifies a single regular file against its expected size, optional CRC-32,
/// and optional lowercase hexadecimal BLAKE3 digest in streaming chunks.
///
/// Never compares `expected_crc` when `has_crc32` is `false`. Does not follow
/// symlinks or hash directories as regular files.
pub fn verify_single_file_with_hashes(
    path: &Path,
    expected_size: u64,
    has_crc32: bool,
    expected_crc: u32,
    expected_blake3: Option<&str>,
) -> Result<bool> {
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file() || metadata.len() != expected_size {
        return Ok(false);
    }
    if !has_crc32 && expected_blake3.is_none() {
        return Ok(true);
    }
    let file = File::open(path)?;
    let mut reader = BufReader::with_capacity(65536, file);
    let mut crc_hasher = has_crc32.then(Hasher::new);
    let mut blake3_hasher = expected_blake3.map(|_| blake3::Hasher::new());
    let mut buf = [0u8; 65536];
    let mut total_bytes = 0u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if let Some(h) = crc_hasher.as_mut() {
            h.update(&buf[..n]);
        }
        if let Some(h) = blake3_hasher.as_mut() {
            h.update(&buf[..n]);
        }
        total_bytes += n as u64;
    }
    if total_bytes != expected_size {
        return Ok(false);
    }
    if let Some(h) = crc_hasher {
        if h.finalize() != expected_crc {
            return Ok(false);
        }
    }
    if let (Some(h), Some(expected_hex)) = (blake3_hasher, expected_blake3) {
        let actual_hex = h.finalize().to_hex();
        if !actual_hex.as_str().eq_ignore_ascii_case(expected_hex) {
            return Ok(false);
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive::{
        ArchiveEntryMetadata, ArchiveFormat, ArchiveInspection, CompressionMethod,
    };
    use std::collections::BTreeMap;
    use tempfile::tempdir;

    #[test]
    fn test_verify_single_file_with_blake3_without_crc32() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("payload.bin");
        let data = b"blake3-verified content without crc32";
        std::fs::write(&file_path, data).unwrap();
        let blake3_hex = blake3::hash(data).to_hex().to_string();
        let real_crc = crc32fast::hash(data);

        // Passing fake CRC-32 must be ignored when has_crc32 = false
        assert!(verify_single_file_with_hashes(
            &file_path,
            data.len() as u64,
            false,
            0xDEAD_BEEF,
            Some(&blake3_hex),
        )
        .unwrap());

        // Legacy verify_single_file still enforces CRC-32
        assert!(verify_single_file(&file_path, data.len() as u64, real_crc).unwrap());
        assert!(!verify_single_file(&file_path, data.len() as u64, real_crc ^ 1).unwrap());

        // Tamper with a single byte while keeping length identical
        let mut tampered = data.to_vec();
        tampered[0] ^= 0xFF;
        std::fs::write(&file_path, &tampered).unwrap();
        assert!(!verify_single_file_with_hashes(
            &file_path,
            data.len() as u64,
            false,
            0xDEAD_BEEF,
            Some(&blake3_hex),
        )
        .unwrap());

        // Directory and symlink are never hashed as regular files
        let subdir = dir.path().join("subdir");
        std::fs::create_dir(&subdir).unwrap();
        assert!(!verify_single_file_with_hashes(&subdir, 0, false, 0, None).unwrap());

        #[cfg(unix)]
        {
            let target = dir.path().join("target.bin");
            std::fs::write(&target, data).unwrap();
            let link = dir.path().join("link.bin");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            assert!(!verify_single_file_with_hashes(
                &link,
                data.len() as u64,
                false,
                0,
                Some(&blake3_hex),
            )
            .unwrap());
        }
    }

    #[test]
    fn test_verify_extracted_output_with_blake3_and_no_crc32() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("item.bin");
        let data = b"verify_extracted_output blake3 test";
        std::fs::write(&file_path, data).unwrap();
        let blake3_hex = blake3::hash(data).to_hex().to_string();

        let mut entries = BTreeMap::new();
        entries.insert(
            "item.bin".to_string(),
            crate::state::manifest::EntryManifestRecord {
                index: 0,
                state: EntryState::Verified,
                compressed_size: data.len() as u64,
                uncompressed_size: data.len() as u64,
                crc32: 0xBAD0_0000,
                local_header_offset: 0,
                data_offset: 0,
                is_dir: false,
                output_path: Some(file_path.clone()),
                last_punched_offset: None,
                has_crc32: false,
                blake3: Some(blake3_hex),
                reclaimable: false,
                is_symlink: false,
                symlink_target: None,
            },
        );

        let manifest = ExtractionManifest {
            version: crate::state::manifest::MANIFEST_VERSION,
            job_id: "b3_test".to_string(),
            created_at_unix: 0,
            updated_at_unix: 0,
            archive: crate::state::manifest::ArchiveManifestInfo {
                path: dir.path().join("dummy.rar"),
                size: 0,
                modified_time_unix: 0,
                identity: "id".to_string(),
                format: ArchiveFormat::Rar5,
                is_solid: false,
                is_multi_volume: false,
                reclaim_supported: false,
                volumes: Vec::new(),
            },
            destination: dir.path().to_path_buf(),
            stream_reclaim: None,
            min_free_bytes: None,
            max_disk_overhead: None,
            stream_reclaim_interval_bytes: None,
            reclaim_mode: None,
            tail_truncated_offset: None,
            entries,
        };

        let tracker = StateTracker::new(manifest, dir.path().join(".unpackr/manifest.json"));
        assert!(tracker.verify_extracted_output().is_empty());

        let mut tampered = data.to_vec();
        tampered[5] ^= 0x01;
        std::fs::write(&file_path, &tampered).unwrap();
        let failures = tracker.verify_extracted_output();
        assert_eq!(failures.len(), 1);
        assert!(failures[0].reason.contains("BLAKE3 mismatch"));

        #[cfg(unix)]
        {
            let real_file = dir.path().join("real.bin");
            std::fs::write(&real_file, data).unwrap();
            std::fs::remove_file(&file_path).unwrap();
            std::os::unix::fs::symlink(&real_file, &file_path).unwrap();
            let sym_failures = tracker.verify_extracted_output();
            assert_eq!(sym_failures.len(), 1);
            assert!(sym_failures[0].reason.contains("symlink"));
        }
    }

    #[test]
    fn test_reconcile_does_not_recover_pending_without_checksums() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("unhashed.bin");
        std::fs::write(&file_path, b"12345").unwrap();

        let inspection = ArchiveInspection {
            path: dir.path().join("dummy.rar"),
            file_size: 100,
            identity: "id".to_string(),
            total_entries: 1,
            total_uncompressed_size: 5,
            total_compressed_size: 5,
            central_directory_offset: 100,
            central_directory_size: 0,
            is_zip64: false,
            has_overlapping_entries: false,
            entries: vec![ArchiveEntryMetadata {
                index: 0,
                name: "unhashed.bin".to_string(),
                compressed_size: 5,
                uncompressed_size: 5,
                compression_method: CompressionMethod::Stored,
                crc32: 0,
                local_header_offset: 0,
                data_offset: 16,
                is_dir: false,
                is_symlink: false,
                external_attributes: 0,
                general_purpose_flags: 0,
                state: EntryState::Pending,
                is_encrypted: false,
                has_crc32: false,
                is_solid_continuation: false,
                is_split: false,
                unix_mode: None,
                reclaimable: false,
                symlink_target: None,
                blake2sp: None,
                header_end_offset: None,
                reclaim_ceiling_offset: None,
            }],
            format: ArchiveFormat::Rar5,
            is_solid: false,
            is_multi_volume: false,
            has_encrypted_headers: false,
            reclaim_supported: false,
            stream_reclaim_supported: false,
            reclaim_blocked_reason: None,
            volumes: Vec::new(),
            reclaim_ceiling_offset: None,
        };

        let manifest =
            ExtractionManifest::create_new("reconcile_test", &inspection, dir.path()).unwrap();
        let mut tracker = StateTracker::new(manifest, dir.path().join(".unpackr/manifest.json"));
        let summary = tracker.reconcile_and_clean(false, false).unwrap();
        assert_eq!(summary.recovered_verified_entries, 0);
        assert_eq!(summary.pending_entries, 1);
    }

    #[test]
    fn test_rar_multivolume_identity_verification() {
        let dir = tempdir().unwrap();
        let v1 = dir.path().join("archive.part1.rar");
        let v2 = dir.path().join("archive.part2.rar");
        std::fs::write(&v1, b"Rar!\x1a\x07\x01\x00volume1-content").unwrap();
        std::fs::write(&v2, b"Rar!\x1a\x07\x01\x00volume2-content").unwrap();

        let volumes = vec![v1.clone(), v2.clone()];
        let total_size =
            std::fs::metadata(&v1).unwrap().len() + std::fs::metadata(&v2).unwrap().len();
        let identity = compute_multivolume_identity(&volumes).unwrap();

        let manifest = ExtractionManifest {
            version: crate::state::manifest::MANIFEST_VERSION,
            job_id: "mv_test".to_string(),
            created_at_unix: 0,
            updated_at_unix: 0,
            archive: crate::state::manifest::ArchiveManifestInfo {
                path: v1.clone(),
                size: total_size,
                modified_time_unix: 0,
                identity,
                format: ArchiveFormat::Rar5,
                is_solid: false,
                is_multi_volume: true,
                reclaim_supported: false,
                volumes: volumes.clone(),
            },
            destination: dir.path().to_path_buf(),
            stream_reclaim: None,
            min_free_bytes: None,
            max_disk_overhead: None,
            stream_reclaim_interval_bytes: None,
            reclaim_mode: None,
            tail_truncated_offset: None,
            entries: BTreeMap::new(),
        };

        let tracker = StateTracker::new(manifest, dir.path().join(".unpackr/manifest.json"));
        assert!(tracker.verify_archive_identity(&v1).is_ok());

        // Tamper with volume 2 keeping identical byte length
        let mut v2_bytes = std::fs::read(&v2).unwrap();
        let last = v2_bytes.len() - 1;
        v2_bytes[last] ^= 0x01;
        std::fs::write(&v2, &v2_bytes).unwrap();
        assert!(tracker.verify_archive_identity(&v1).is_err());

        // Tamper with volume 2 changing total size
        v2_bytes.push(0x99);
        std::fs::write(&v2, &v2_bytes).unwrap();
        assert!(tracker.verify_archive_identity(&v1).is_err());
    }

    #[cfg(feature = "rar")]
    #[test]
    fn test_rar5_reclaimed_identity_verification_without_zip_magic() {
        use std::io::{Seek, SeekFrom, Write};
        use std::process::Command;

        let has_rar = Command::new("rar")
            .arg("-?")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if !has_rar {
            return;
        }

        let dir = tempdir().unwrap();
        let payload = vec![0x42u8; 64 * 1024];
        std::fs::write(dir.path().join("first.bin"), &payload).unwrap();
        std::fs::write(dir.path().join("second.txt"), b"surviving entry").unwrap();

        let archive_path = dir.path().join("reclaimed.rar");
        let out = Command::new("rar")
            .args([
                "a",
                "-ma5",
                "-s-",
                "-m0",
                "reclaimed.rar",
                "first.bin",
                "second.txt",
            ])
            .current_dir(dir.path())
            .output()
            .expect("failed to execute rar CLI");
        assert!(out.status.success());

        let inspection = ArchiveInspector::inspect(&archive_path).unwrap();
        assert_eq!(inspection.format, ArchiveFormat::Rar5);
        assert!(inspection.reclaim_supported);

        let mut manifest =
            ExtractionManifest::create_new("rarreclaimed", &inspection, dir.path()).unwrap();
        let first = inspection
            .entries
            .iter()
            .find(|e| e.name == "first.bin")
            .unwrap();
        assert!(first.reclaimable);

        // Simulate in-place hole punch (zero payload bytes, keep file size unchanged)
        {
            let mut f = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&archive_path)
                .unwrap();
            f.seek(SeekFrom::Start(first.data_offset)).unwrap();
            f.write_all(&vec![0u8; first.compressed_size as usize])
                .unwrap();
            f.flush().unwrap();
        }

        // Confirm header does NOT carry ZIP local file header signature 0x04034b50
        let mut head = [0u8; 4];
        File::open(&archive_path)
            .unwrap()
            .read_exact(&mut head)
            .unwrap();
        assert_ne!(u32::from_le_bytes(head), 0x04034b50);

        manifest.entries.get_mut("first.bin").unwrap().state = EntryState::Reclaimed;
        let tracker = StateTracker::new(manifest, dir.path().join(".unpackr/manifest.json"));

        let verified = tracker
            .verify_archive_identity_with_inspection(&archive_path)
            .expect("reclaimed RAR5 identity verification should pass without ZIP magic");
        let verified_insp = verified.expect("expected inspection to be returned");
        assert_eq!(verified_insp.format, ArchiveFormat::Rar5);
        assert_eq!(verified_insp.entries.len(), 2);

        // Tampering with expected metadata in manifest fails verification
        let mut bad_manifest = tracker.manifest.clone();
        bad_manifest
            .entries
            .get_mut("second.txt")
            .unwrap()
            .uncompressed_size += 1;
        let bad_tracker =
            StateTracker::new(bad_manifest, dir.path().join(".unpackr/manifest.json"));
        assert!(bad_tracker
            .verify_archive_identity_with_inspection(&archive_path)
            .is_err());

        // Format mismatch fails verification
        let mut wrong_fmt_manifest = tracker.manifest.clone();
        wrong_fmt_manifest.archive.format = ArchiveFormat::Rar4;
        let wrong_fmt_tracker = StateTracker::new(
            wrong_fmt_manifest,
            dir.path().join(".unpackr/manifest.json"),
        );
        assert!(wrong_fmt_tracker
            .verify_archive_identity_with_inspection(&archive_path)
            .is_err());
    }

    #[cfg(unix)]
    #[test]
    fn test_verify_symlink_entries_and_tamper_detection() {
        let dir = tempdir().unwrap();
        let target_path = dir.path().join("target.txt");
        let target_data = b"safe target";
        std::fs::write(&target_path, target_data).unwrap();

        let safe_link = dir.path().join("safe_link.txt");
        std::os::unix::fs::symlink("target.txt", &safe_link).unwrap();

        let unrecorded_link = dir.path().join("legacy_link.txt");
        std::os::unix::fs::symlink("target.txt", &unrecorded_link).unwrap();

        let mut entries = BTreeMap::new();
        entries.insert(
            "target.txt".to_string(),
            crate::state::manifest::EntryManifestRecord {
                index: 0,
                state: EntryState::Verified,
                compressed_size: target_data.len() as u64,
                uncompressed_size: target_data.len() as u64,
                crc32: crc32fast::hash(target_data),
                local_header_offset: 0,
                data_offset: 0,
                is_dir: false,
                output_path: Some(target_path.clone()),
                last_punched_offset: None,
                has_crc32: true,
                blake3: None,
                reclaimable: false,
                is_symlink: false,
                symlink_target: None,
            },
        );
        entries.insert(
            "safe_link.txt".to_string(),
            crate::state::manifest::EntryManifestRecord {
                index: 1,
                state: EntryState::Verified,
                compressed_size: 0,
                uncompressed_size: 0,
                crc32: 0,
                local_header_offset: 0,
                data_offset: 0,
                is_dir: false,
                output_path: Some(safe_link.clone()),
                last_punched_offset: None,
                has_crc32: false,
                blake3: None,
                reclaimable: false,
                is_symlink: true,
                symlink_target: Some("target.txt".to_string()),
            },
        );
        entries.insert(
            "legacy_link.txt".to_string(),
            crate::state::manifest::EntryManifestRecord {
                index: 2,
                state: EntryState::Verified,
                compressed_size: 0,
                uncompressed_size: 0,
                crc32: 0,
                local_header_offset: 0,
                data_offset: 0,
                is_dir: false,
                output_path: Some(unrecorded_link.clone()),
                last_punched_offset: None,
                has_crc32: false,
                blake3: None,
                reclaimable: false,
                is_symlink: true,
                symlink_target: None,
            },
        );

        let manifest = ExtractionManifest {
            version: crate::state::manifest::MANIFEST_VERSION,
            job_id: "sym_test".to_string(),
            created_at_unix: 0,
            updated_at_unix: 0,
            archive: crate::state::manifest::ArchiveManifestInfo {
                path: dir.path().join("dummy.rar"),
                size: 0,
                modified_time_unix: 0,
                identity: "id".to_string(),
                format: ArchiveFormat::Rar5,
                is_solid: false,
                is_multi_volume: false,
                reclaim_supported: false,
                volumes: Vec::new(),
            },
            destination: dir.path().to_path_buf(),
            stream_reclaim: None,
            min_free_bytes: None,
            max_disk_overhead: None,
            stream_reclaim_interval_bytes: None,
            reclaim_mode: None,
            tail_truncated_offset: None,
            entries,
        };

        let tracker = StateTracker::new(manifest, dir.path().join(".unpackr/manifest.json"));
        let failures = tracker.verify_extracted_output();
        assert!(failures.is_empty(), "expected pass, got: {:?}", failures);

        // Tamper symlink target -> must fail
        std::fs::remove_file(&safe_link).unwrap();
        std::os::unix::fs::symlink("../../etc/passwd", &safe_link).unwrap();
        let failures = tracker.verify_extracted_output();
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].entry_name, "safe_link.txt");
        assert!(failures[0].reason.contains("Symlink target mismatch"));

        // Replace symlink entry with a regular file -> must fail
        std::fs::remove_file(&safe_link).unwrap();
        std::fs::write(&safe_link, b"not a symlink").unwrap();
        let failures = tracker.verify_extracted_output();
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].entry_name, "safe_link.txt");
        assert!(failures[0].reason.contains("Expected symlink"));

        // Restore safe symlink, replace regular file with symlink -> must fail
        std::fs::remove_file(&safe_link).unwrap();
        std::os::unix::fs::symlink("target.txt", &safe_link).unwrap();
        let decoy = dir.path().join("decoy.txt");
        std::fs::write(&decoy, target_data).unwrap();
        std::fs::remove_file(&target_path).unwrap();
        std::os::unix::fs::symlink(&decoy, &target_path).unwrap();
        let failures = tracker.verify_extracted_output();
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].entry_name, "target.txt");
        assert!(failures[0].reason.contains("symlink"));

        // Reconcile: pending symlink with recorded target recovers, without target does not,
        // and verified symlink with tampered target is removed and reset to Pending.
        let mut rec_manifest = tracker.manifest.clone();
        std::fs::remove_file(&target_path).unwrap();
        std::fs::write(&target_path, target_data).unwrap();
        rec_manifest.entries.get_mut("safe_link.txt").unwrap().state = EntryState::Pending;
        rec_manifest
            .entries
            .get_mut("legacy_link.txt")
            .unwrap()
            .state = EntryState::Pending;
        let mut rec_tracker =
            StateTracker::new(rec_manifest, dir.path().join(".unpackr/manifest.json"));
        let summary = rec_tracker.reconcile_and_clean(false, true).unwrap();
        assert_eq!(summary.recovered_verified_entries, 1);
        assert_eq!(
            rec_tracker.manifest.entries["safe_link.txt"].state,
            EntryState::Verified
        );
        assert_eq!(
            rec_tracker.manifest.entries["legacy_link.txt"].state,
            EntryState::Pending
        );

        std::fs::remove_file(&safe_link).unwrap();
        std::os::unix::fs::symlink("wrong.txt", &safe_link).unwrap();
        let summary2 = rec_tracker.reconcile_and_clean(false, true).unwrap();
        assert_eq!(summary2.missing_verified_reset, 1);
        assert_eq!(
            rec_tracker.manifest.entries["safe_link.txt"].state,
            EntryState::Pending
        );
        assert!(std::fs::symlink_metadata(&safe_link).is_err());
    }

    fn make_entry_record(
        index: usize,
        state: EntryState,
        size: u64,
        reclaimable: bool,
    ) -> crate::state::manifest::EntryManifestRecord {
        crate::state::manifest::EntryManifestRecord {
            index,
            state,
            compressed_size: size,
            uncompressed_size: size,
            crc32: 0,
            local_header_offset: 0,
            data_offset: 0,
            is_dir: false,
            output_path: None,
            last_punched_offset: None,
            has_crc32: false,
            blake3: None,
            reclaimable,
            is_symlink: false,
            symlink_target: None,
        }
    }

    #[test]
    fn test_tail_truncate_identity_verification() {
        let dir = tempdir().unwrap();
        let archive_path = dir.path().join("trunc.zip");
        let original_data = vec![0x5Au8; 1024];
        std::fs::write(&archive_path, &original_data).unwrap();
        let identity = compute_archive_identity(&archive_path).unwrap();

        let mut entries = BTreeMap::new();
        entries.insert(
            "a.bin".to_string(),
            make_entry_record(0, EntryState::Pending, 512, true),
        );
        entries.insert(
            "b.bin".to_string(),
            make_entry_record(1, EntryState::Reclaimed, 512, true),
        );

        let manifest = ExtractionManifest {
            version: crate::state::manifest::MANIFEST_VERSION,
            job_id: "tail_test".to_string(),
            created_at_unix: 0,
            updated_at_unix: 0,
            archive: crate::state::manifest::ArchiveManifestInfo {
                path: archive_path.clone(),
                size: 1024,
                modified_time_unix: 0,
                identity,
                format: ArchiveFormat::Zip,
                is_solid: false,
                is_multi_volume: false,
                reclaim_supported: true,
                volumes: Vec::new(),
            },
            destination: dir.path().to_path_buf(),
            stream_reclaim: None,
            min_free_bytes: None,
            max_disk_overhead: None,
            stream_reclaim_interval_bytes: None,
            reclaim_mode: None,
            tail_truncated_offset: None,
            entries,
        };

        let mut tracker = StateTracker::new(manifest, dir.path().join(".unpackr/manifest.json"));
        tracker.set_reclaim_mode(ReclaimMode::TailTruncate);
        tracker.set_tail_truncated_offset(512);
        assert!(tracker.manifest_needs_save);

        // Truncate archive to 512 bytes (no EOCD) -> must succeed when offset matches
        let f = std::fs::OpenOptions::new()
            .write(true)
            .open(&archive_path)
            .unwrap();
        f.set_len(512).unwrap();
        drop(f);
        assert!(tracker
            .verify_archive_identity_with_password(&archive_path, None)
            .unwrap()
            .is_none());

        // Tampered shorter length -> must fail
        let f = std::fs::OpenOptions::new()
            .write(true)
            .open(&archive_path)
            .unwrap();
        f.set_len(400).unwrap();
        drop(f);
        assert!(tracker
            .verify_archive_identity_with_password(&archive_path, None)
            .is_err());

        // Tampered longer length (past expected, still <= original) -> must fail
        let f = std::fs::OpenOptions::new()
            .write(true)
            .open(&archive_path)
            .unwrap();
        f.set_len(600).unwrap();
        drop(f);
        assert!(tracker
            .verify_archive_identity_with_password(&archive_path, None)
            .is_err());

        // File grew past original archive size -> must fail even if offset matches
        let f = std::fs::OpenOptions::new()
            .write(true)
            .open(&archive_path)
            .unwrap();
        f.set_len(1025).unwrap();
        drop(f);
        tracker.set_tail_truncated_offset(1025);
        assert!(tracker
            .verify_archive_identity_with_password(&archive_path, None)
            .is_err());

        // Unlinked file while Pending entry exists -> must fail
        std::fs::remove_file(&archive_path).unwrap();
        tracker.set_tail_truncated_offset(0);
        assert!(tracker
            .verify_archive_identity_with_password(&archive_path, None)
            .is_err());

        // Unlinked file when all entries are Reclaimed and offset is 0 -> must pass
        tracker.manifest.entries.get_mut("a.bin").unwrap().state = EntryState::Reclaimed;
        assert!(tracker
            .verify_archive_identity_with_password(&archive_path, None)
            .unwrap()
            .is_none());
    }

    #[test]
    fn test_readonly_formats_identity_verification() {
        let formats = [
            ArchiveFormat::Tar,
            ArchiveFormat::TarGz,
            ArchiveFormat::TarBz2,
            ArchiveFormat::TarXz,
            ArchiveFormat::TarZst,
            ArchiveFormat::SevenZ,
        ];

        for format in formats {
            let dir = tempdir().unwrap();
            let archive_path = dir
                .path()
                .join(format!("sample.{}", format.default_extension()));
            let data = b"readonly-archive-payload-bytes-0123456789";
            std::fs::write(&archive_path, data).unwrap();
            let identity = compute_archive_identity(&archive_path).unwrap();

            let mut entries = BTreeMap::new();
            entries.insert(
                "file.bin".to_string(),
                make_entry_record(0, EntryState::Pending, data.len() as u64, false),
            );

            let manifest = ExtractionManifest {
                version: crate::state::manifest::MANIFEST_VERSION,
                job_id: "ro_test".to_string(),
                created_at_unix: 0,
                updated_at_unix: 0,
                archive: crate::state::manifest::ArchiveManifestInfo {
                    path: archive_path.clone(),
                    size: data.len() as u64,
                    modified_time_unix: 0,
                    identity,
                    format,
                    is_solid: false,
                    is_multi_volume: false,
                    reclaim_supported: false,
                    volumes: Vec::new(),
                },
                destination: dir.path().to_path_buf(),
                stream_reclaim: None,
                min_free_bytes: None,
                max_disk_overhead: None,
                stream_reclaim_interval_bytes: None,
                reclaim_mode: None,
                tail_truncated_offset: None,
                entries,
            };

            let tracker = StateTracker::new(manifest, dir.path().join(".unpackr/manifest.json"));
            assert!(
                tracker
                    .verify_archive_identity_with_password(&archive_path, None)
                    .unwrap()
                    .is_none(),
                "expected {:?} identity check to pass",
                format
            );

            // Fail closed if reclaimed_count() > 0 (even if TailTruncate is set)
            let mut reclaimed_manifest = tracker.manifest.clone();
            reclaimed_manifest.reclaim_mode = Some(ReclaimMode::TailTruncate);
            reclaimed_manifest
                .entries
                .get_mut("file.bin")
                .unwrap()
                .state = EntryState::Reclaimed;
            let reclaimed_tracker = StateTracker::new(
                reclaimed_manifest,
                dir.path().join(".unpackr/manifest.json"),
            );
            assert!(
                reclaimed_tracker
                    .verify_archive_identity_with_password(&archive_path, None)
                    .is_err(),
                "expected {:?} to fail closed with reclaimed entries",
                format
            );

            // Fail on same-size tamper (identity mismatch)
            let mut tampered = data.to_vec();
            tampered[0] ^= 0xFF;
            std::fs::write(&archive_path, &tampered).unwrap();
            assert!(
                tracker
                    .verify_archive_identity_with_password(&archive_path, None)
                    .is_err(),
                "expected {:?} to fail on identity mismatch",
                format
            );

            // Fail on size mismatch
            tampered.push(0x01);
            std::fs::write(&archive_path, &tampered).unwrap();
            assert!(
                tracker
                    .verify_archive_identity_with_password(&archive_path, None)
                    .is_err(),
                "expected {:?} to fail on size mismatch",
                format
            );
        }
    }
}
