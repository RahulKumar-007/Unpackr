use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::archive::{ArchiveFormat, EntryState, ZipArchiveInspection};
use crate::reclamation::ReclaimMode;

pub const MANIFEST_VERSION: u32 = 1;

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveManifestInfo {
    pub path: PathBuf,
    pub size: u64,
    pub modified_time_unix: u64,
    pub identity: String,
    #[serde(default)]
    pub format: ArchiveFormat,
    #[serde(default)]
    pub is_solid: bool,
    #[serde(default)]
    pub is_multi_volume: bool,
    #[serde(default = "default_true")]
    pub reclaim_supported: bool,
    #[serde(default)]
    pub volumes: Vec<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntryManifestRecord {
    pub index: usize,
    pub state: EntryState,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub crc32: u32,
    pub local_header_offset: u64,
    pub data_offset: u64,
    pub is_dir: bool,
    pub output_path: Option<PathBuf>,
    #[serde(default)]
    pub last_punched_offset: Option<u64>,
    #[serde(default = "default_true")]
    pub has_crc32: bool,
    #[serde(default)]
    pub blake3: Option<String>,
    #[serde(default = "default_true")]
    pub reclaimable: bool,
    #[serde(default)]
    pub is_symlink: bool,
    #[serde(default)]
    pub symlink_target: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtractionManifest {
    pub version: u32,
    pub job_id: String,
    pub created_at_unix: u64,
    pub updated_at_unix: u64,
    pub archive: ArchiveManifestInfo,
    pub destination: PathBuf,
    #[serde(default)]
    pub stream_reclaim: Option<bool>,
    #[serde(default)]
    pub min_free_bytes: Option<u64>,
    #[serde(default)]
    pub max_disk_overhead: Option<u64>,
    #[serde(default)]
    pub stream_reclaim_interval_bytes: Option<u64>,
    #[serde(default)]
    pub reclaim_mode: Option<ReclaimMode>,
    #[serde(default)]
    pub tail_truncated_offset: Option<u64>,
    pub entries: BTreeMap<String, EntryManifestRecord>,
}

impl ExtractionManifest {
    /// Creates a fresh manifest initialized with all entries in PENDING state.
    pub fn create_new(
        job_id: &str,
        inspection: &ZipArchiveInspection,
        destination: &Path,
    ) -> Result<Self> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let archive_mtime = fs::metadata(&inspection.path)
            .and_then(|m| m.modified())
            .and_then(|t| t.duration_since(UNIX_EPOCH).map_err(std::io::Error::other))
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let mut entries = BTreeMap::new();
        for entry in &inspection.entries {
            entries.insert(
                entry.name.clone(),
                EntryManifestRecord {
                    index: entry.index,
                    state: EntryState::Pending,
                    compressed_size: entry.compressed_size,
                    uncompressed_size: entry.uncompressed_size,
                    crc32: entry.crc32,
                    local_header_offset: entry.local_header_offset,
                    data_offset: entry.data_offset,
                    is_dir: entry.is_dir,
                    output_path: None,
                    last_punched_offset: None,
                    has_crc32: entry.has_crc32,
                    blake3: None,
                    reclaimable: entry.reclaimable,
                    is_symlink: entry.is_symlink,
                    symlink_target: entry.symlink_target.clone(),
                },
            );
        }

        Ok(Self {
            version: MANIFEST_VERSION,
            job_id: job_id.to_string(),
            created_at_unix: now,
            updated_at_unix: now,
            archive: ArchiveManifestInfo {
                path: inspection.path.clone(),
                size: inspection.file_size,
                modified_time_unix: archive_mtime,
                identity: inspection.identity.clone(),
                format: inspection.format,
                is_solid: inspection.is_solid,
                is_multi_volume: inspection.is_multi_volume,
                reclaim_supported: inspection.reclaim_supported,
                volumes: inspection.volumes.clone(),
            },
            destination: destination.to_path_buf(),
            stream_reclaim: None,
            min_free_bytes: None,
            max_disk_overhead: None,
            stream_reclaim_interval_bytes: None,
            reclaim_mode: None,
            tail_truncated_offset: None,
            entries,
        })
    }

    /// Loads and parses a manifest file from disk.
    pub fn load(path: &Path) -> Result<Self> {
        let file =
            File::open(path).with_context(|| format!("Failed to open manifest at {:?}", path))?;
        let reader = BufReader::new(file);
        let manifest: ExtractionManifest = serde_json::from_reader(reader)
            .with_context(|| format!("Failed to parse manifest JSON at {:?}", path))?;
        if manifest.version != MANIFEST_VERSION {
            bail!(
                "Manifest version {} is not supported (expected {})",
                manifest.version,
                MANIFEST_VERSION
            );
        }
        Ok(manifest)
    }

    /// Atomically persists the manifest file to disk using a write-to-temp-then-rename strategy.
    pub fn save_atomic(&self, path: &Path) -> Result<()> {
        let parent_dir = path.parent();
        if let Some(parent) = parent_dir {
            fs::create_dir_all(parent)
                .with_context(|| format!("Failed to create manifest directory {:?}", parent))?;
        }

        let temp_filename = format!(".manifest_{}_{}.tmp", self.job_id, std::process::id());
        let temp_path = path
            .parent()
            .unwrap_or_else(|| Path::new(""))
            .join(temp_filename);

        {
            let temp_file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&temp_path)
                .with_context(|| {
                    format!("Failed to create temporary manifest at {:?}", temp_path)
                })?;
            let mut writer = BufWriter::new(temp_file);
            serde_json::to_writer_pretty(&mut writer, self)
                .with_context(|| "Failed to serialize manifest JSON")?;
            writer.flush()?;
            let inner_file = writer.into_inner()?;
            inner_file.sync_all()?;
        }

        #[cfg(not(windows))]
        fs::rename(&temp_path, path).with_context(|| {
            format!(
                "Failed to atomically rename manifest from {:?} to {:?}",
                temp_path, path
            )
        })?;

        #[cfg(windows)]
        {
            const MAX_ATTEMPTS: usize = 5;
            let mut last_err = None;
            for attempt in 0..MAX_ATTEMPTS {
                match fs::rename(&temp_path, path) {
                    Ok(()) => {
                        last_err = None;
                        break;
                    }
                    Err(e)
                        if attempt + 1 < MAX_ATTEMPTS
                            && e.kind() == std::io::ErrorKind::PermissionDenied =>
                    {
                        last_err = Some(e);
                        std::thread::sleep(std::time::Duration::from_millis(
                            10 * (attempt as u64 + 1),
                        ));
                    }
                    Err(e) => {
                        last_err = Some(e);
                        break;
                    }
                }
            }
            if let Some(e) = last_err {
                return Err(e).with_context(|| {
                    format!(
                        "Failed to atomically rename manifest from {:?} to {:?}",
                        temp_path, path
                    )
                });
            }
        }

        #[cfg(unix)]
        if let Some(parent) = parent_dir {
            if let Ok(dir_file) = File::open(parent) {
                let _ = dir_file.sync_all();
            }
        }

        Ok(())
    }

    pub fn verified_count(&self) -> usize {
        self.entries
            .values()
            .filter(|e| matches!(e.state, EntryState::Verified | EntryState::Reclaimed))
            .count()
    }

    pub fn failed_count(&self) -> usize {
        self.entries
            .values()
            .filter(|e| matches!(e.state, EntryState::Failed(_)))
            .count()
    }

    pub fn pending_count(&self) -> usize {
        self.entries
            .values()
            .filter(|e| matches!(e.state, EntryState::Pending))
            .count()
    }

    pub fn extracting_count(&self) -> usize {
        self.entries
            .values()
            .filter(|e| matches!(e.state, EntryState::Extracting))
            .count()
    }

    pub fn extracted_count(&self) -> usize {
        self.entries
            .values()
            .filter(|e| matches!(e.state, EntryState::Extracted))
            .count()
    }

    pub fn reclaimed_count(&self) -> usize {
        self.entries
            .values()
            .filter(|e| matches!(e.state, EntryState::Reclaimed))
            .count()
    }

    pub fn skipped_count(&self) -> usize {
        self.entries
            .values()
            .filter(|e| matches!(e.state, EntryState::Skipped))
            .count()
    }

    pub fn total_uncompressed_bytes(&self) -> u64 {
        self.entries.values().map(|e| e.uncompressed_size).sum()
    }

    pub fn verified_uncompressed_bytes(&self) -> u64 {
        self.entries
            .values()
            .filter(|e| matches!(e.state, EntryState::Verified | EntryState::Reclaimed))
            .map(|e| e.uncompressed_size)
            .sum()
    }

    /// Records the lowercase hexadecimal BLAKE3 digest for an entry.
    pub fn set_entry_blake3(&mut self, name: &str, blake3_hex: impl AsRef<str>) {
        if let Some(record) = self.entries.get_mut(name) {
            record.blake3 = Some(blake3_hex.as_ref().to_ascii_lowercase());
        }
    }

    /// Records the extracted symlink target path for a symlink entry.
    pub fn set_entry_symlink_target(&mut self, name: &str, target: impl Into<String>) {
        if let Some(record) = self.entries.get_mut(name) {
            record.is_symlink = true;
            record.symlink_target = Some(target.into());
        }
    }

    /// Records the current tail-truncated byte length of the source archive.
    pub fn set_tail_truncated_offset(&mut self, offset: u64) {
        self.tail_truncated_offset = Some(offset);
        self.updated_at_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
    }

    pub fn progress_percent(&self) -> f64 {
        if self.entries.is_empty() {
            100.0
        } else {
            let completed = self
                .entries
                .values()
                .filter(|e| {
                    matches!(
                        e.state,
                        EntryState::Verified | EntryState::Reclaimed | EntryState::Skipped
                    )
                })
                .count();
            (completed as f64 / self.entries.len() as f64) * 100.0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive::{ArchiveEntryMetadata, ArchiveInspection, CompressionMethod};
    use tempfile::tempdir;

    #[test]
    fn test_legacy_v1_zip_manifest_json_defaults() {
        let legacy_json = r#"{
            "version": 1,
            "job_id": "sample_12345678",
            "created_at_unix": 1700000000,
            "updated_at_unix": 1700000001,
            "archive": {
                "path": "/tmp/sample.zip",
                "size": 1024,
                "modified_time_unix": 1700000000,
                "identity": "abcdef0123456789"
            },
            "destination": "/tmp/out",
            "entries": {
                "hello.txt": {
                    "index": 0,
                    "state": "Verified",
                    "compressed_size": 10,
                    "uncompressed_size": 12,
                    "crc32": 305419896,
                    "local_header_offset": 0,
                    "data_offset": 39,
                    "is_dir": false,
                    "output_path": "/tmp/out/hello.txt"
                }
            }
        }"#;

        let manifest: ExtractionManifest = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(manifest.version, MANIFEST_VERSION);
        assert_eq!(manifest.archive.format, ArchiveFormat::Zip);
        assert!(manifest.reclaim_mode.is_none());
        assert!(manifest.tail_truncated_offset.is_none());
        assert!(!manifest.archive.is_solid);
        assert!(!manifest.archive.is_multi_volume);
        assert!(manifest.archive.reclaim_supported);
        assert!(manifest.archive.volumes.is_empty());

        let entry = manifest.entries.get("hello.txt").unwrap();
        assert!(entry.has_crc32);
        assert!(entry.blake3.is_none());
        assert!(entry.reclaimable);
        assert!(!entry.is_symlink);
        assert!(entry.symlink_target.is_none());
        assert_eq!(entry.crc32, 305419896);
    }

    #[test]
    fn test_rar_manifest_round_trip() {
        let dir = tempdir().unwrap();
        let part1 = dir.path().join("set.part1.rar");
        let part2 = dir.path().join("set.part2.rar");
        fs::write(&part1, b"Rar!\x1a\x07\x01\x00part1").unwrap();
        fs::write(&part2, b"Rar!\x1a\x07\x01\x00part2").unwrap();

        let inspection = ArchiveInspection {
            path: part1.clone(),
            file_size: 26,
            identity: "deadbeef12345678".to_string(),
            total_entries: 1,
            total_uncompressed_size: 42,
            total_compressed_size: 20,
            central_directory_offset: 26,
            central_directory_size: 0,
            is_zip64: false,
            has_overlapping_entries: false,
            entries: vec![ArchiveEntryMetadata {
                index: 0,
                name: "data.bin".to_string(),
                compressed_size: 20,
                uncompressed_size: 42,
                compression_method: CompressionMethod::from_rar5_method(3),
                crc32: 0,
                local_header_offset: 8,
                data_offset: 40,
                is_dir: false,
                is_symlink: false,
                external_attributes: 0o100644 << 16,
                general_purpose_flags: 0,
                state: EntryState::Pending,
                is_encrypted: false,
                has_crc32: false,
                is_solid_continuation: false,
                is_split: true,
                unix_mode: Some(0o100644),
                reclaimable: false,
                symlink_target: None,
                blake2sp: Some([0xAB; 32]),
                header_end_offset: Some(40),
                reclaim_ceiling_offset: None,
            }],
            format: ArchiveFormat::Rar5,
            is_solid: false,
            is_multi_volume: true,
            has_encrypted_headers: false,
            reclaim_supported: false,
            stream_reclaim_supported: false,
            reclaim_blocked_reason: Some("Multi-volume archive".to_string()),
            volumes: vec![part1.clone(), part2.clone()],
            reclaim_ceiling_offset: None,
        };

        let mut manifest =
            ExtractionManifest::create_new("setpart1_deadbeef", &inspection, dir.path()).unwrap();
        let upper_hex = "AABBCCDD".repeat(8);
        manifest.set_entry_blake3("data.bin", &upper_hex);

        let manifest_path = dir.path().join(".unpackr/manifest.json");
        manifest.save_atomic(&manifest_path).unwrap();

        let reloaded = ExtractionManifest::load(&manifest_path).unwrap();
        assert_eq!(reloaded.version, MANIFEST_VERSION);
        assert_eq!(reloaded.archive.format, ArchiveFormat::Rar5);
        assert!(!reloaded.archive.is_solid);
        assert!(reloaded.archive.is_multi_volume);
        assert!(!reloaded.archive.reclaim_supported);
        assert_eq!(reloaded.archive.volumes, vec![part1, part2]);

        let entry = reloaded.entries.get("data.bin").unwrap();
        assert!(!entry.has_crc32);
        assert!(!entry.reclaimable);
        assert_eq!(entry.blake3.as_deref(), Some("aabbccdd".repeat(8).as_str()));
    }

    #[test]
    fn test_tail_truncate_fields_round_trip() {
        let dir = tempdir().unwrap();
        let archive_path = dir.path().join("sample.zip");
        fs::write(&archive_path, b"dummy").unwrap();

        let inspection = ArchiveInspection {
            path: archive_path,
            file_size: 1024,
            identity: "0123456789abcdef".to_string(),
            total_entries: 0,
            total_uncompressed_size: 0,
            total_compressed_size: 0,
            central_directory_offset: 1024,
            central_directory_size: 0,
            is_zip64: false,
            has_overlapping_entries: false,
            entries: Vec::new(),
            format: ArchiveFormat::Zip,
            is_solid: false,
            is_multi_volume: false,
            has_encrypted_headers: false,
            reclaim_supported: true,
            stream_reclaim_supported: false,
            reclaim_blocked_reason: None,
            volumes: Vec::new(),
            reclaim_ceiling_offset: None,
        };

        let mut manifest =
            ExtractionManifest::create_new("tail_round_trip", &inspection, dir.path()).unwrap();
        assert_eq!(manifest.version, MANIFEST_VERSION);
        assert!(manifest.reclaim_mode.is_none());
        assert!(manifest.tail_truncated_offset.is_none());

        manifest.reclaim_mode = Some(ReclaimMode::TailTruncate);
        manifest.updated_at_unix = 0;
        manifest.set_tail_truncated_offset(512);
        assert_eq!(manifest.tail_truncated_offset, Some(512));
        assert!(manifest.updated_at_unix > 0);

        let manifest_path = dir.path().join(".unpackr/manifest.json");
        manifest.save_atomic(&manifest_path).unwrap();

        let reloaded = ExtractionManifest::load(&manifest_path).unwrap();
        assert_eq!(reloaded.version, MANIFEST_VERSION);
        assert_eq!(reloaded.reclaim_mode, Some(ReclaimMode::TailTruncate));
        assert_eq!(reloaded.tail_truncated_offset, Some(512));
    }
}
