use globset::{Glob, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::archive::{
    ArchiveFormat, ArchiveInspection, ArchiveInspector, CompressionMethod, EntryState,
    ZipEntryMetadata,
};
#[cfg(feature = "rar")]
use crate::archive::{
    RarArchiveSession, RarEntryDecision, RarExtractor, RarPassOutcome, RarStreamOutcome,
};
#[cfg(feature = "sevenz")]
use crate::archive::{SevenZEntryDecision, SevenZExtractor, SevenZPassOutcome, SevenZSession};
#[cfg(feature = "tar")]
use crate::archive::{TarEntryDecision, TarExtractor, TarPassOutcome};
use crate::extraction::collision::CollisionPolicy;
use crate::extraction::error::ExtractionError;
use crate::extraction::worker::{
    check_disk_space_guardrails, clamp_io_buffer_bytes, effective_max_compression_ratio,
    AsyncPunchWorker, EntryWorker, StreamReclaimContext, WorkerResult, DEFAULT_IO_BUFFER_BYTES,
    DEFAULT_STREAM_RECLAIM_INTERVAL_BYTES, DEFAULT_STREAM_SAFETY_MARGIN_BYTES,
};
#[cfg(any(feature = "rar", feature = "tar", feature = "sevenz"))]
use crate::extraction::worker::{
    create_safe_symlink, prepare_safe_entry_with_options, BoundedSymlinkHandle,
    BoundedSymlinkWriter, EntrySinkLimits, PreparedEntry, SafeEntrySinkHandle,
};
use crate::reclamation::{
    check_reclaim_writable, get_free_disk_bytes, get_physical_allocated_bytes,
    get_sparse_granularity, merge_byte_range, open_sequential_read, supports_sparse_files,
    ArchiveHolePuncher, ArchiveTailTruncator, ReclaimMode, SleepGuard,
};
use crate::security::{
    check_forbidden_device_type, check_symlink_traversal, resolve_safe_dest, sanitize_entry_path,
};
use crate::state::job::{find_manifest_for_job, global_jobs_dir, JobId};
use crate::state::manifest::ExtractionManifest;
use crate::state::tracker::StateTracker;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, clap::ValueEnum)]
pub enum EntryOrder {
    /// Process entries in ascending archive byte offset order (best sequential I/O).
    #[default]
    Offset,
    /// Process directories first, then smallest uncompressed files first.
    SmallestFirst,
    /// Process directories first, then highest compressed/uncompressed ratio first
    /// (reclaims the most bytes per byte written, lowering entry-level peak overhead).
    BestRatio,
}

/// Compiled glob matcher for selective `--include` / `--exclude` extraction.
///
/// If `include` is empty, all entries match by default.
/// `exclude` always takes precedence over `include`.
#[derive(Clone, Debug)]
pub struct SelectionMatcher {
    include: Option<GlobSet>,
    exclude: Option<GlobSet>,
}

impl SelectionMatcher {
    pub fn empty() -> Self {
        Self {
            include: None,
            exclude: None,
        }
    }

    pub fn compile(include: &[String], exclude: &[String]) -> Result<Self, ExtractionError> {
        let build = |patterns: &[String]| -> Result<Option<GlobSet>, ExtractionError> {
            if patterns.is_empty() {
                return Ok(None);
            }
            let mut builder = GlobSetBuilder::new();
            for pat in patterns {
                let normalized = pat.replace('\\', "/");
                let glob = Glob::new(&normalized)
                    .map_err(|e| ExtractionError::InvalidPattern(format!("'{}': {}", pat, e)))?;
                builder.add(glob);
            }
            let set = builder.build().map_err(|e| {
                ExtractionError::InvalidPattern(format!("Failed to compile glob set: {}", e))
            })?;
            Ok(Some(set))
        };

        Ok(Self {
            include: build(include)?,
            exclude: build(exclude)?,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.include.is_none() && self.exclude.is_none()
    }

    pub fn matches(&self, entry_name: &str) -> bool {
        if self.is_empty() {
            return true;
        }
        let normalized = entry_name.replace('\\', "/");
        let candidate = normalized.strip_prefix("./").unwrap_or(&normalized);

        if let Some(ref ex) = self.exclude {
            if ex.is_match(candidate) || ex.is_match(candidate.trim_end_matches('/')) {
                return false;
            }
        }
        match &self.include {
            None => true,
            Some(inc) => inc.is_match(candidate) || inc.is_match(candidate.trim_end_matches('/')),
        }
    }
}

/// Returns a cloned entry list sorted in descending `local_header_offset` order
/// (highest offset first, closest to Central Directory) for safe tail truncation.
fn sort_entries_tail_truncate(entries: &[ZipEntryMetadata]) -> Vec<ZipEntryMetadata> {
    let mut sorted = entries.to_vec();
    sorted.sort_by(|a, b| {
        b.local_header_offset
            .cmp(&a.local_header_offset)
            .then_with(|| b.index.cmp(&a.index))
    });
    sorted
}

/// Rebuilds an `ArchiveInspection` directly from a persisted manifest when a ZIP archive
/// has been tail-truncated (its EOCD/CD no longer exists).
///
/// For any entry that still needs extraction, recovers `compression_method` and
/// `general_purpose_flags` directly from its intact Local File Header.
fn rebuild_inspection_from_tail_truncated_manifest(
    archive_path: &Path,
    manifest: &ExtractionManifest,
) -> Result<ArchiveInspection, ExtractionError> {
    let current_len = std::fs::metadata(archive_path)
        .map(|m| m.len())
        .unwrap_or(0);
    let mut file = if current_len > 0 {
        Some(File::open(archive_path).map_err(|e| ExtractionError::Io {
            entry: archive_path.to_string_lossy().to_string(),
            source: e,
        })?)
    } else {
        None
    };

    let mut entries = Vec::with_capacity(manifest.entries.len());
    let mut total_uncompressed_size = 0u64;
    let mut total_compressed_size = 0u64;

    for (name, rec) in &manifest.entries {
        let needs_extract = !matches!(
            rec.state,
            EntryState::Verified | EntryState::Reclaimed | EntryState::Skipped
        );
        let (compression_method, general_purpose_flags) = if needs_extract {
            let f = file.as_mut().ok_or_else(|| {
                ExtractionError::Archive(format!(
                    "Tail-truncated archive is empty while entry '{}' is still pending",
                    name
                ))
            })?;
            let lfh_end = rec.local_header_offset.checked_add(30).ok_or_else(|| {
                ExtractionError::Archive(format!(
                    "Local header offset overflows u64 for entry '{}'",
                    name
                ))
            })?;
            if lfh_end > current_len {
                return Err(ExtractionError::Archive(format!(
                    "Tail-truncated archive (len={}) is missing Local File Header for pending entry '{}' (offset={})",
                    current_len, name, rec.local_header_offset
                )));
            }
            f.seek(SeekFrom::Start(rec.local_header_offset))
                .map_err(|e| ExtractionError::Io {
                    entry: name.clone(),
                    source: e,
                })?;
            let mut lfh = [0u8; 30];
            f.read_exact(&mut lfh).map_err(|e| ExtractionError::Io {
                entry: name.clone(),
                source: e,
            })?;
            let sig = u32::from_le_bytes([lfh[0], lfh[1], lfh[2], lfh[3]]);
            if sig != crate::archive::zip::SIGNATURE_LOCAL_FILE_HEADER {
                return Err(ExtractionError::Archive(format!(
                    "Invalid Local File Header signature 0x{:08X} for pending entry '{}' at offset {}",
                    sig, name, rec.local_header_offset
                )));
            }
            let gp_flags = u16::from_le_bytes([lfh[6], lfh[7]]);
            let method = CompressionMethod::from_u16(u16::from_le_bytes([lfh[8], lfh[9]]));
            (method, gp_flags)
        } else {
            (CompressionMethod::Stored, 0)
        };

        let (external_attributes, unix_mode) = if rec.is_dir {
            (0o040755u32 << 16, Some(0o040755u32))
        } else if rec.is_symlink {
            (0o120777u32 << 16, Some(0o120777u32))
        } else {
            (0, None)
        };

        total_uncompressed_size = total_uncompressed_size.saturating_add(rec.uncompressed_size);
        total_compressed_size = total_compressed_size.saturating_add(rec.compressed_size);

        entries.push(ZipEntryMetadata {
            index: rec.index,
            name: name.clone(),
            compressed_size: rec.compressed_size,
            uncompressed_size: rec.uncompressed_size,
            compression_method,
            crc32: rec.crc32,
            local_header_offset: rec.local_header_offset,
            data_offset: rec.data_offset,
            is_dir: rec.is_dir,
            is_symlink: rec.is_symlink,
            external_attributes,
            general_purpose_flags,
            state: rec.state.clone(),
            is_encrypted: (general_purpose_flags & 0x0001) != 0,
            has_crc32: rec.has_crc32,
            is_solid_continuation: false,
            is_split: false,
            unix_mode,
            reclaimable: rec.reclaimable,
            symlink_target: rec.symlink_target.clone(),
            blake2sp: None,
            header_end_offset: Some(rec.data_offset),
            reclaim_ceiling_offset: Some(current_len),
        });
    }

    entries.sort_by_key(|e| e.index);

    Ok(ArchiveInspection {
        path: archive_path.to_path_buf(),
        file_size: manifest.archive.size,
        identity: manifest.archive.identity.clone(),
        total_entries: entries.len(),
        total_uncompressed_size,
        total_compressed_size,
        central_directory_offset: current_len,
        central_directory_size: 0,
        is_zip64: false,
        has_overlapping_entries: false,
        entries,
        format: ArchiveFormat::Zip,
        is_solid: false,
        is_multi_volume: false,
        has_encrypted_headers: false,
        reclaim_supported: true,
        stream_reclaim_supported: false,
        reclaim_blocked_reason: None,
        volumes: vec![archive_path.to_path_buf()],
        reclaim_ceiling_offset: Some(current_len),
    })
}

/// Returns a cloned entry list sorted according to `order`.
pub fn sort_entries_by_order(
    entries: &[crate::archive::ZipEntryMetadata],
    order: EntryOrder,
) -> Vec<crate::archive::ZipEntryMetadata> {
    let mut sorted = entries.to_vec();
    match order {
        EntryOrder::Offset => {
            sorted.sort_by_key(|e| (e.data_offset, e.index));
        }
        EntryOrder::SmallestFirst => {
            sorted.sort_by_key(|e| (!e.is_dir, e.uncompressed_size, e.data_offset, e.index));
        }
        EntryOrder::BestRatio => {
            sorted.sort_by(|a, b| {
                (!a.is_dir)
                    .cmp(&(!b.is_dir))
                    .then_with(|| {
                        let ra = a.compressed_size as f64 / a.uncompressed_size.max(1) as f64;
                        let rb = b.compressed_size as f64 / b.uncompressed_size.max(1) as f64;
                        rb.partial_cmp(&ra).unwrap_or(std::cmp::Ordering::Equal)
                    })
                    .then_with(|| (a.data_offset, a.index).cmp(&(b.data_offset, b.index)))
            });
        }
    }
    sorted
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ExtractionOptions {
    pub destination: PathBuf,
    pub collision_policy: CollisionPolicy,
    pub enable_sparse: bool,
    pub max_compression_ratio: f64,
    pub reclaim_archive: bool,
    pub state_dir: Option<PathBuf>,
    pub verbose: bool,
    pub quiet: bool,
    #[serde(default)]
    pub max_total_size: Option<u64>,
    #[serde(default)]
    pub max_file_size: Option<u64>,
    #[serde(default)]
    pub max_entries: Option<usize>,
    #[serde(default)]
    pub stream_reclaim: bool,
    #[serde(default)]
    pub min_free_bytes: Option<u64>,
    #[serde(default)]
    pub max_disk_overhead: Option<u64>,
    #[serde(default = "default_stream_reclaim_interval")]
    pub stream_reclaim_interval_bytes: u64,
    #[serde(default = "default_io_buffer_bytes")]
    pub io_buffer_bytes: usize,
    #[serde(default)]
    pub allow_sleep: bool,
    #[serde(default)]
    pub delete_archive_after_verify: bool,
    #[serde(default)]
    pub entry_order: EntryOrder,
    /// Optional password for encrypted RAR/ZIP/7z archives. Kept strictly in memory.
    #[serde(skip)]
    pub password: Option<String>,
    /// In-place reclamation strategy (`Auto`, `HolePunch`, `TailTruncate`).
    #[serde(default)]
    pub reclaim_mode: ReclaimMode,
    /// Optional glob patterns restricting extracted entries to matches.
    #[serde(default)]
    pub include_patterns: Vec<String>,
    /// Optional glob patterns excluding matching entries (always wins over include).
    #[serde(default)]
    pub exclude_patterns: Vec<String>,
    /// Validate preflight/security/collisions and return summary without writing to disk.
    #[serde(default)]
    pub dry_run: bool,
}

impl ExtractionOptions {
    /// Compiles include/exclude globs and tests whether `entry_name` should be extracted.
    pub fn matches_selection(&self, entry_name: &str) -> Result<bool, ExtractionError> {
        Ok(
            SelectionMatcher::compile(&self.include_patterns, &self.exclude_patterns)?
                .matches(entry_name),
        )
    }

    pub fn has_filters(&self) -> bool {
        !self.include_patterns.is_empty() || !self.exclude_patterns.is_empty()
    }
}

impl std::fmt::Debug for ExtractionOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExtractionOptions")
            .field("destination", &self.destination)
            .field("collision_policy", &self.collision_policy)
            .field("enable_sparse", &self.enable_sparse)
            .field("max_compression_ratio", &self.max_compression_ratio)
            .field("reclaim_archive", &self.reclaim_archive)
            .field("state_dir", &self.state_dir)
            .field("verbose", &self.verbose)
            .field("quiet", &self.quiet)
            .field("max_total_size", &self.max_total_size)
            .field("max_file_size", &self.max_file_size)
            .field("max_entries", &self.max_entries)
            .field("stream_reclaim", &self.stream_reclaim)
            .field("min_free_bytes", &self.min_free_bytes)
            .field("max_disk_overhead", &self.max_disk_overhead)
            .field(
                "stream_reclaim_interval_bytes",
                &self.stream_reclaim_interval_bytes,
            )
            .field("io_buffer_bytes", &self.io_buffer_bytes)
            .field("allow_sleep", &self.allow_sleep)
            .field(
                "delete_archive_after_verify",
                &self.delete_archive_after_verify,
            )
            .field("entry_order", &self.entry_order)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("reclaim_mode", &self.reclaim_mode)
            .field("include_patterns", &self.include_patterns)
            .field("exclude_patterns", &self.exclude_patterns)
            .field("dry_run", &self.dry_run)
            .finish()
    }
}

fn default_stream_reclaim_interval() -> u64 {
    DEFAULT_STREAM_RECLAIM_INTERVAL_BYTES
}

fn default_io_buffer_bytes() -> usize {
    DEFAULT_IO_BUFFER_BYTES
}

pub const DEFAULT_MAX_ENTRIES: usize = 100_000;

impl Default for ExtractionOptions {
    fn default() -> Self {
        Self {
            destination: PathBuf::from("."),
            collision_policy: CollisionPolicy::Fail,
            enable_sparse: true,
            max_compression_ratio: 100.0,
            reclaim_archive: false,
            state_dir: None,
            verbose: false,
            quiet: false,
            max_total_size: None,
            max_file_size: None,
            max_entries: Some(DEFAULT_MAX_ENTRIES),
            stream_reclaim: false,
            min_free_bytes: None,
            max_disk_overhead: None,
            stream_reclaim_interval_bytes: DEFAULT_STREAM_RECLAIM_INTERVAL_BYTES,
            io_buffer_bytes: DEFAULT_IO_BUFFER_BYTES,
            allow_sleep: false,
            delete_archive_after_verify: false,
            entry_order: EntryOrder::Offset,
            password: None,
            reclaim_mode: ReclaimMode::Auto,
            include_patterns: Vec::new(),
            exclude_patterns: Vec::new(),
            dry_run: false,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ResumeOptions {
    pub destination_override: Option<PathBuf>,
    pub archive_override: Option<PathBuf>,
    pub retry_failed: bool,
    pub verify_existing: bool,
    pub collision_policy: Option<CollisionPolicy>,
    pub enable_sparse: bool,
    pub max_compression_ratio: f64,
    pub reclaim_archive: bool,
    pub verbose: bool,
    pub quiet: bool,
    #[serde(default)]
    pub max_total_size: Option<u64>,
    #[serde(default)]
    pub max_file_size: Option<u64>,
    #[serde(default)]
    pub max_entries: Option<usize>,
    #[serde(default)]
    pub stream_reclaim: bool,
    #[serde(default)]
    pub min_free_bytes: Option<u64>,
    #[serde(default)]
    pub max_disk_overhead: Option<u64>,
    #[serde(default = "default_stream_reclaim_interval")]
    pub stream_reclaim_interval_bytes: u64,
    #[serde(default = "default_io_buffer_bytes")]
    pub io_buffer_bytes: usize,
    #[serde(default)]
    pub allow_sleep: bool,
    #[serde(default)]
    pub delete_archive_after_verify: bool,
    #[serde(default)]
    pub entry_order: EntryOrder,
    /// Optional password for encrypted RAR/ZIP/7z archives. Kept strictly in memory.
    #[serde(skip)]
    pub password: Option<String>,
    /// In-place reclamation strategy (`Auto`, `HolePunch`, `TailTruncate`).
    #[serde(default)]
    pub reclaim_mode: ReclaimMode,
    /// Optional glob patterns restricting extracted entries to matches.
    #[serde(default)]
    pub include_patterns: Vec<String>,
    /// Optional glob patterns excluding matching entries (always wins over include).
    #[serde(default)]
    pub exclude_patterns: Vec<String>,
    /// Validate preflight/security/collisions and return summary without writing to disk.
    #[serde(default)]
    pub dry_run: bool,
}

impl ResumeOptions {
    /// Compiles include/exclude globs and tests whether `entry_name` should be extracted.
    pub fn matches_selection(&self, entry_name: &str) -> Result<bool, ExtractionError> {
        Ok(
            SelectionMatcher::compile(&self.include_patterns, &self.exclude_patterns)?
                .matches(entry_name),
        )
    }

    pub fn has_filters(&self) -> bool {
        !self.include_patterns.is_empty() || !self.exclude_patterns.is_empty()
    }
}

impl std::fmt::Debug for ResumeOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResumeOptions")
            .field("destination_override", &self.destination_override)
            .field("archive_override", &self.archive_override)
            .field("retry_failed", &self.retry_failed)
            .field("verify_existing", &self.verify_existing)
            .field("collision_policy", &self.collision_policy)
            .field("enable_sparse", &self.enable_sparse)
            .field("max_compression_ratio", &self.max_compression_ratio)
            .field("reclaim_archive", &self.reclaim_archive)
            .field("verbose", &self.verbose)
            .field("quiet", &self.quiet)
            .field("max_total_size", &self.max_total_size)
            .field("max_file_size", &self.max_file_size)
            .field("max_entries", &self.max_entries)
            .field("stream_reclaim", &self.stream_reclaim)
            .field("min_free_bytes", &self.min_free_bytes)
            .field("max_disk_overhead", &self.max_disk_overhead)
            .field(
                "stream_reclaim_interval_bytes",
                &self.stream_reclaim_interval_bytes,
            )
            .field("io_buffer_bytes", &self.io_buffer_bytes)
            .field("allow_sleep", &self.allow_sleep)
            .field(
                "delete_archive_after_verify",
                &self.delete_archive_after_verify,
            )
            .field("entry_order", &self.entry_order)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("reclaim_mode", &self.reclaim_mode)
            .field("include_patterns", &self.include_patterns)
            .field("exclude_patterns", &self.exclude_patterns)
            .field("dry_run", &self.dry_run)
            .finish()
    }
}

impl Default for ResumeOptions {
    fn default() -> Self {
        Self {
            destination_override: None,
            archive_override: None,
            retry_failed: false,
            verify_existing: false,
            collision_policy: None,
            enable_sparse: true,
            max_compression_ratio: 100.0,
            reclaim_archive: false,
            verbose: false,
            quiet: false,
            max_total_size: None,
            max_file_size: None,
            max_entries: None,
            stream_reclaim: false,
            min_free_bytes: None,
            max_disk_overhead: None,
            stream_reclaim_interval_bytes: DEFAULT_STREAM_RECLAIM_INTERVAL_BYTES,
            io_buffer_bytes: DEFAULT_IO_BUFFER_BYTES,
            allow_sleep: false,
            delete_archive_after_verify: false,
            entry_order: EntryOrder::Offset,
            password: None,
            reclaim_mode: ReclaimMode::Auto,
            include_patterns: Vec::new(),
            exclude_patterns: Vec::new(),
            dry_run: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtractionSummary {
    pub job_id: String,
    pub archive_path: PathBuf,
    pub destination: PathBuf,
    pub manifest_path: PathBuf,
    pub total_entries: usize,
    pub extracted_files: usize,
    pub skipped_files: usize,
    pub created_directories: usize,
    pub total_uncompressed_bytes: u64,
    pub sparse_bytes_saved: u64,
    pub reclaimed_archive_bytes: u64,
    pub peak_disk_footprint_bytes: u64,
    pub throughput_mb_per_sec: f64,
    pub duration: Duration,
    #[serde(default)]
    pub baseline_free_bytes: Option<u64>,
    #[serde(default)]
    pub min_free_bytes_observed: Option<u64>,
    #[serde(default)]
    pub final_free_bytes: Option<u64>,
    #[serde(default)]
    pub peak_net_overhead_bytes: Option<u64>,
    #[serde(default)]
    pub final_archive_physical_bytes: Option<u64>,
    #[serde(default)]
    pub elapsed_secs: f64,
    #[serde(default)]
    pub archive_deleted: bool,
    #[serde(default)]
    pub diagnostic_hint: Option<String>,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub filtered_out_entries: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtractionProgress {
    pub current_entry_index: usize,
    pub total_entries: usize,
    pub current_entry_name: String,
    pub bytes_extracted: u64,
    pub total_uncompressed_bytes: u64,
    pub sparse_bytes_saved: u64,
    pub reclaimed_archive_bytes: u64,
    pub peak_disk_footprint_bytes: u64,
    pub throughput_mb_per_sec: f64,
    #[serde(default)]
    pub total_compressed_bytes: u64,
    #[serde(default)]
    pub archive_physical_bytes: u64,
    #[serde(default)]
    pub current_entry_bytes: u64,
    #[serde(default)]
    pub current_entry_total_bytes: u64,
    #[serde(default)]
    pub free_bytes: Option<u64>,
    #[serde(default)]
    pub net_overhead_bytes: Option<u64>,
    #[serde(default)]
    pub min_free_bytes: Option<u64>,
    #[serde(default)]
    pub max_disk_overhead: Option<u64>,
    #[serde(default)]
    pub elapsed_secs: f64,
    #[serde(default)]
    pub archive_file_size: u64,
    #[serde(default)]
    pub central_directory_offset: u64,
    #[serde(default)]
    pub central_directory_size: u64,
    #[serde(default)]
    pub active_read_range: Option<(u64, u64)>,
    #[serde(default)]
    pub reclaimed_ranges: Vec<(u64, u64)>,
    #[serde(default)]
    pub crc_failures: usize,
    #[serde(default)]
    pub is_paused: bool,
}

struct DestinationLock {
    _file: File,
}

impl DestinationLock {
    fn acquire(dir: &Path) -> Result<Self, ExtractionError> {
        let _ = std::fs::create_dir_all(dir);
        let lock_path = dir.join(".lock");
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| ExtractionError::Io {
                entry: lock_path.to_string_lossy().to_string(),
                source: e,
            })?;

        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let ret = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if ret != 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EWOULDBLOCK)
                    || err.raw_os_error() == Some(libc::EAGAIN)
                {
                    return Err(ExtractionError::Archive(format!(
                        "Another unpackr process is currently extracting to destination {:?}",
                        dir
                    )));
                }
            }
        }

        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::Foundation::{GetLastError, ERROR_LOCK_VIOLATION};
            use windows_sys::Win32::Storage::FileSystem::{
                LockFileEx, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY,
            };
            use windows_sys::Win32::System::IO::OVERLAPPED;

            let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
            let ok = unsafe {
                LockFileEx(
                    file.as_raw_handle(),
                    LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                    0,
                    1,
                    0,
                    &mut overlapped,
                )
            };
            if ok == 0 {
                let err_code = unsafe { GetLastError() };
                if err_code == ERROR_LOCK_VIOLATION {
                    return Err(ExtractionError::Archive(format!(
                        "Another unpackr process is currently extracting to destination {:?}",
                        dir
                    )));
                }
            }
        }

        Ok(Self { _file: file })
    }
}

struct ProcessEntriesParams<'a> {
    archive_path: &'a Path,
    destination: &'a Path,
    manifest_path: &'a Path,
    entries: &'a [crate::archive::ZipEntryMetadata],
    total_uncompressed_archive_size: u64,
    total_compressed_archive_size: u64,
    collision_policy: CollisionPolicy,
    enable_sparse: bool,
    max_compression_ratio: f64,
    max_file_size: Option<u64>,
    verbose: bool,
    quiet: bool,
    start_time: Instant,
    initial_archive_phys: u64,
    already_extracted_bytes: u64,
    already_reclaimed_bytes: u64,
    stream_reclaim: bool,
    stream_reclaim_interval_bytes: u64,
    io_buffer_bytes: usize,
    delete_archive_after_verify: bool,
    min_free_bytes: Option<u64>,
    max_disk_overhead: Option<u64>,
    initial_dest_free_bytes: Option<u64>,
    initial_archive_free_bytes: Option<u64>,
    archive_file_size: u64,
    central_directory_offset: u64,
    central_directory_size: u64,
    initial_reclaimed_ranges: Vec<(u64, u64)>,
    cancel_token: Option<Arc<AtomicBool>>,
    pause_token: Option<Arc<AtomicBool>>,
    password: Option<&'a [u8]>,
    matcher: &'a SelectionMatcher,
    tail_truncate_mode: bool,
}

fn process_entries<F: FnMut(ExtractionProgress)>(
    mut archive_file: File,
    mut puncher: Option<ArchiveHolePuncher>,
    mut tail_truncator: Option<ArchiveTailTruncator>,
    tracker: &mut StateTracker,
    params: ProcessEntriesParams,
    mut on_progress: F,
) -> Result<ExtractionSummary, ExtractionError> {
    let mut current_extracted_bytes = params.already_extracted_bytes;
    let mut current_sparse_saved = 0u64;
    let mut current_reclaimed_bytes = 0u64;
    let peak_disk_footprint_cell = std::cell::Cell::new(
        params
            .initial_archive_phys
            .saturating_add(params.already_extracted_bytes),
    );
    let baseline_free_bytes = params.initial_dest_free_bytes;
    let min_free_observed_cell = std::cell::Cell::new(baseline_free_bytes);
    let record_free_sample = |avail: u64| match min_free_observed_cell.get() {
        Some(prev) if avail < prev => min_free_observed_cell.set(Some(avail)),
        None => min_free_observed_cell.set(Some(avail)),
        _ => {}
    };

    let mut extracted_files = 0;
    let mut skipped_files = 0;
    let mut filtered_out_entries = 0usize;
    let mut created_directories = 0;
    let mut crc_failures = 0usize;
    let mut total_uncompressed_bytes = 0u64;
    let mut sparse_bytes_saved = 0u64;
    let mut warned_reclamation_unsupported = false;
    let mut all_reclaimed_ranges = params.initial_reclaimed_ranges.clone();

    // Crash-safe tail-truncation setup:
    // 1. Persist full manifest with `reclaim_mode = TailTruncate` BEFORE truncating a single byte.
    // 2. Truncate trailing CD/Zip64/EOCD down to max remaining unverified `data_end_offset`.
    if params.tail_truncate_mode {
        if let Some(ref mut trunc) = tail_truncator {
            tracker.set_reclaim_mode(ReclaimMode::TailTruncate);
            tracker
                .flush()
                .map_err(|e| ExtractionError::Archive(e.to_string()))?;

            let initial_ceiling = params
                .entries
                .iter()
                .filter(|e| {
                    !matches!(
                        tracker.manifest.entries.get(&e.name).map(|r| &r.state),
                        Some(EntryState::Verified | EntryState::Reclaimed | EntryState::Skipped)
                    )
                })
                .map(|e| e.data_end_offset())
                .max()
                .unwrap_or(0);

            if initial_ceiling < trunc.current_len() {
                trunc.set_min_keep_offset(initial_ceiling).map_err(|e| {
                    ExtractionError::Archive(format!("Tail-truncate setup failed: {}", e))
                })?;
                let reclaimed = trunc.truncate_to(initial_ceiling).map_err(|e| {
                    ExtractionError::Archive(format!("Initial CD tail-truncation failed: {}", e))
                })?;
                current_reclaimed_bytes = current_reclaimed_bytes.saturating_add(reclaimed);
                if reclaimed > 0 {
                    merge_byte_range(
                        &mut all_reclaimed_ranges,
                        initial_ceiling,
                        initial_ceiling.saturating_add(reclaimed),
                    );
                }
                tracker.set_tail_truncated_offset(initial_ceiling);
                tracker
                    .flush()
                    .map_err(|e| ExtractionError::Archive(e.to_string()))?;
            } else if tracker.manifest.tail_truncated_offset.is_none() {
                tracker.set_tail_truncated_offset(trunc.current_len());
                tracker
                    .flush()
                    .map_err(|e| ExtractionError::Archive(e.to_string()))?;
            }
        }
    }

    let combined_ranges = |base: &[(u64, u64)], extra: &[(u64, u64)]| -> Vec<(u64, u64)> {
        if extra.is_empty() {
            return base.to_vec();
        }
        let mut merged = base.to_vec();
        for &(s, e) in extra {
            merge_byte_range(&mut merged, s, e);
        }
        merged
    };

    for (i, entry) in params.entries.iter().enumerate() {
        if let Some(ref cancel) = params.cancel_token {
            if cancel.load(Ordering::Relaxed) {
                let _ = tracker.flush();
                return Err(ExtractionError::Archive(
                    "Extraction cancelled by user".to_string(),
                ));
            }
        }

        if let Some(ref pause) = params.pause_token {
            if pause.load(Ordering::Relaxed) {
                let _ = tracker.flush();
                let elapsed_secs = params.start_time.elapsed().as_secs_f64();
                let newly = current_extracted_bytes.saturating_sub(params.already_extracted_bytes);
                let live_mb_s = if elapsed_secs > 0.0 {
                    (newly as f64 / 1_048_576.0) / elapsed_secs
                } else {
                    0.0
                };
                let free_now = get_free_disk_bytes(params.destination).ok();
                let net_overhead = match (baseline_free_bytes, free_now) {
                    (Some(base), Some(avail)) => Some(base.saturating_sub(avail)),
                    _ => None,
                };
                let ranges_snap = puncher
                    .as_ref()
                    .map(|p| combined_ranges(&all_reclaimed_ranges, p.reclaimed_ranges()))
                    .unwrap_or_else(|| all_reclaimed_ranges.clone());
                on_progress(ExtractionProgress {
                    current_entry_index: i + 1,
                    total_entries: params.entries.len(),
                    current_entry_name: entry.name.clone(),
                    bytes_extracted: current_extracted_bytes,
                    total_uncompressed_bytes: params.total_uncompressed_archive_size,
                    sparse_bytes_saved,
                    reclaimed_archive_bytes: params.already_reclaimed_bytes
                        + current_reclaimed_bytes,
                    peak_disk_footprint_bytes: peak_disk_footprint_cell.get(),
                    throughput_mb_per_sec: live_mb_s,
                    total_compressed_bytes: params.total_compressed_archive_size,
                    archive_physical_bytes: params
                        .initial_archive_phys
                        .saturating_sub(current_reclaimed_bytes),
                    current_entry_bytes: 0,
                    current_entry_total_bytes: entry.uncompressed_size,
                    free_bytes: free_now,
                    net_overhead_bytes: net_overhead,
                    min_free_bytes: params.min_free_bytes,
                    max_disk_overhead: params.max_disk_overhead,
                    elapsed_secs,
                    archive_file_size: params.archive_file_size,
                    central_directory_offset: params.central_directory_offset,
                    central_directory_size: params.central_directory_size,
                    active_read_range: Some((entry.data_offset, entry.data_end_offset())),
                    reclaimed_ranges: ranges_snap,
                    crc_failures,
                    is_paused: true,
                });
                while pause.load(Ordering::Relaxed) {
                    if let Some(ref cancel) = params.cancel_token {
                        if cancel.load(Ordering::Relaxed) {
                            let _ = tracker.flush();
                            return Err(ExtractionError::Archive(
                                "Extraction cancelled by user".to_string(),
                            ));
                        }
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        }

        if !params.matcher.matches(&entry.name) {
            filtered_out_entries += 1;
            skipped_files += 1;
            continue;
        }

        if params.collision_policy != CollisionPolicy::Overwrite
            && params.collision_policy != CollisionPolicy::Rename
        {
            if let Some(record) = tracker.manifest.entries.get(&entry.name) {
                if matches!(record.state, EntryState::Verified | EntryState::Reclaimed) {
                    if params.verbose && !params.quiet {
                        println!(
                            "[{}/{}] (Verified) Skipping: {}",
                            i + 1,
                            params.entries.len(),
                            entry.name
                        );
                    }
                    if !entry.is_dir {
                        extracted_files += 1;
                        total_uncompressed_bytes += entry.uncompressed_size;
                    } else {
                        created_directories += 1;
                    }
                    continue;
                } else if matches!(record.state, EntryState::Skipped) {
                    skipped_files += 1;
                    continue;
                }
            }
        }

        if params.verbose && !params.quiet {
            println!(
                "[{}/{}] Extracting: {}",
                i + 1,
                params.entries.len(),
                entry.name
            );
        }

        // Security check: Single file resource limit
        if let Some(max_file) = params.max_file_size {
            if entry.uncompressed_size > max_file {
                return Err(ExtractionError::ResourceLimitExceeded(format!(
                    "Entry '{}' uncompressed size is {} bytes, exceeding configured limit of {} bytes",
                    entry.name, entry.uncompressed_size, max_file
                )));
            }
        }

        // Hard free-space guardrails before starting entry
        check_disk_space_guardrails(
            params.destination,
            Some(params.archive_path),
            params.min_free_bytes,
            params.max_disk_overhead,
            params.initial_dest_free_bytes,
            params.initial_archive_free_bytes,
        )?;

        // Transition: PENDING -> EXTRACTING
        tracker.set_entry_extracting(&entry.name);
        if params.stream_reclaim && entry.compressed_size >= params.stream_reclaim_interval_bytes {
            tracker.manifest_needs_save = true;
            let _ = tracker.flush();
        }

        let total_entries_count = params.entries.len();
        let entry_name_for_cb = entry.name.clone();
        let start_time_for_cb = params.start_time;
        let base_extracted_bytes = current_extracted_bytes;
        let session_reclaimed_base = current_reclaimed_bytes;
        let base_reclaimed_bytes = params.already_reclaimed_bytes + current_reclaimed_bytes;
        let already_extracted_base = params.already_extracted_bytes;
        let total_uncomp_archive = params.total_uncompressed_archive_size;
        let total_comp_archive = params.total_compressed_archive_size;
        let sparse_saved_base = sparse_bytes_saved;
        let initial_arch_phys = params.initial_archive_phys;
        let dest_for_cb = params.destination;
        let entry_total_bytes = entry.uncompressed_size;
        let min_free_cfg = params.min_free_bytes;
        let max_overhead_cfg = params.max_disk_overhead;
        let peak_fp_cell = &peak_disk_footprint_cell;
        let min_free_cell = &min_free_observed_cell;
        let archive_file_sz = params.archive_file_size;
        let cd_off = params.central_directory_offset;
        let cd_sz = params.central_directory_size;
        let entry_data_start = entry.data_offset;
        let entry_data_end = entry.data_end_offset();
        let base_ranges_ref = &all_reclaimed_ranges;
        let mut stream_progress_cb =
            |entry_written: u64,
             entry_punched: u64,
             confirmed_pos: u64,
             is_paused: bool,
             live_punched_ranges: &[(u64, u64)]| {
                let elapsed_secs = start_time_for_cb.elapsed().as_secs_f64();
                let total_so_far = base_extracted_bytes.saturating_add(entry_written);
                let total_reclaimed_so_far = base_reclaimed_bytes.saturating_add(entry_punched);
                let session_reclaimed_so_far = session_reclaimed_base.saturating_add(entry_punched);
                let arch_phys_live = initial_arch_phys.saturating_sub(session_reclaimed_so_far);
                let live_footprint =
                    arch_phys_live.saturating_add(total_so_far.saturating_sub(sparse_saved_base));
                if live_footprint > peak_fp_cell.get() {
                    peak_fp_cell.set(live_footprint);
                }
                let free_now = get_free_disk_bytes(dest_for_cb).ok();
                if let Some(avail) = free_now {
                    match min_free_cell.get() {
                        Some(prev) if avail < prev => min_free_cell.set(Some(avail)),
                        None => min_free_cell.set(Some(avail)),
                        _ => {}
                    }
                }
                let net_overhead = match (baseline_free_bytes, free_now) {
                    (Some(base), Some(avail)) => Some(base.saturating_sub(avail)),
                    _ => None,
                };
                let newly = total_so_far.saturating_sub(already_extracted_base);
                let live_mb_s = if elapsed_secs > 0.0 {
                    (newly as f64 / 1_048_576.0) / elapsed_secs
                } else {
                    0.0
                };
                let active_start = confirmed_pos.max(entry_data_start).min(entry_data_end);
                let active_range = if entry_data_end > entry_data_start {
                    Some((active_start, entry_data_end))
                } else {
                    None
                };
                let mut merged_ranges = base_ranges_ref.clone();
                for &(s, e) in live_punched_ranges {
                    merge_byte_range(&mut merged_ranges, s, e);
                }
                on_progress(ExtractionProgress {
                    current_entry_index: i + 1,
                    total_entries: total_entries_count,
                    current_entry_name: entry_name_for_cb.clone(),
                    bytes_extracted: total_so_far,
                    total_uncompressed_bytes: total_uncomp_archive,
                    sparse_bytes_saved: sparse_saved_base,
                    reclaimed_archive_bytes: total_reclaimed_so_far,
                    peak_disk_footprint_bytes: peak_fp_cell.get(),
                    throughput_mb_per_sec: live_mb_s,
                    total_compressed_bytes: total_comp_archive,
                    archive_physical_bytes: arch_phys_live,
                    current_entry_bytes: entry_written,
                    current_entry_total_bytes: entry_total_bytes,
                    free_bytes: free_now,
                    net_overhead_bytes: net_overhead,
                    min_free_bytes: min_free_cfg,
                    max_disk_overhead: max_overhead_cfg,
                    elapsed_secs,
                    archive_file_size: archive_file_sz,
                    central_directory_offset: cd_off,
                    central_directory_size: cd_sz,
                    active_read_range: active_range,
                    reclaimed_ranges: merged_ranges,
                    crc_failures,
                    is_paused,
                });
            };

        let use_async_punch = params.stream_reclaim
            && puncher.is_some()
            && !entry.is_dir
            && entry.compressed_size >= params.stream_reclaim_interval_bytes;
        let mut async_worker = if use_async_punch {
            puncher
                .take()
                .map(|p| AsyncPunchWorker::spawn(p, entry.data_offset))
        } else {
            None
        };

        let mut stream_ctx = StreamReclaimContext {
            puncher: if async_worker.is_none() {
                puncher.as_mut()
            } else {
                None
            },
            async_puncher: async_worker.as_mut(),
            stream_reclaim: params.stream_reclaim,
            punch_interval_bytes: params.stream_reclaim_interval_bytes,
            safety_margin_bytes: DEFAULT_STREAM_SAFETY_MARGIN_BYTES,
            io_buffer_bytes: params.io_buffer_bytes,
            min_free_bytes: params.min_free_bytes,
            max_disk_overhead: params.max_disk_overhead,
            free_check_path: params.destination,
            archive_free_check_path: Some(params.archive_path),
            initial_free_bytes: params.initial_dest_free_bytes,
            initial_archive_free_bytes: params.initial_archive_free_bytes,
            cancel_token: params.cancel_token.as_ref(),
            pause_token: params.pause_token.as_ref(),
            next_punch_cursor: entry.data_offset,
            punched_this_entry: 0,
            on_stream_progress: Some(&mut stream_progress_cb),
        };

        let (mut result, entry_blake3) = match EntryWorker::extract_entry_with_password(
            &mut archive_file,
            entry,
            params.destination,
            params.collision_policy,
            params.enable_sparse,
            params.max_compression_ratio,
            params.password,
            Some(&mut stream_ctx),
            params.tail_truncate_mode,
        ) {
            Ok((r, b3)) => (Ok(r), b3),
            Err(e) => (Err(e), None),
        };
        let mut stream_punched_bytes = stream_ctx.punched_this_entry;
        let mut stream_next_cursor = stream_ctx.next_punch_cursor;

        // Always join the background punch worker before tail-punching or moving to the next entry!
        if let Some(worker) = async_worker.take() {
            let (returned_puncher, bg_punched, bg_cursor, bg_err) = worker.finish();
            puncher = Some(returned_puncher);
            stream_punched_bytes = bg_punched;
            if bg_punched > 0 {
                stream_next_cursor = bg_cursor;
            }
            if let Some(e) = bg_err {
                if result.is_ok() {
                    result = Err(ExtractionError::Archive(format!(
                        "Background mid-entry reclamation failed for '{}': {}",
                        entry.name, e
                    )));
                }
            }
        }

        match result {
            Ok(WorkerResult::Extracted {
                path,
                uncompressed_bytes,
                sparse_bytes_saved: sparse_saved,
            }) => {
                if let Some(ref b3) = entry_blake3 {
                    tracker.set_entry_blake3(&entry.name, b3);
                }
                tracker.set_entry_extracted(&entry.name);

                let mut punched_bytes = stream_punched_bytes;
                let mut is_reclaimed = stream_punched_bytes > 0;
                let mut final_punched_cursor: Option<u64> = if stream_punched_bytes > 0 {
                    Some(stream_next_cursor)
                } else {
                    None
                };

                if let Some(ref mut trunc) = tail_truncator {
                    // Crash-safe ordering:
                    // 1. Persist `Verified` durably BEFORE truncating any archive bytes.
                    tracker
                        .set_entry_verified(&entry.name, path.clone())
                        .map_err(|e| ExtractionError::Archive(e.to_string()))?;

                    // 2. Compute new tail ceiling = max `data_end_offset` of all remaining unverified entries (or 0).
                    let next_ceiling = params
                        .entries
                        .iter()
                        .filter(|other| {
                            !matches!(
                                tracker.manifest.entries.get(&other.name).map(|r| &r.state),
                                Some(
                                    EntryState::Verified
                                        | EntryState::Reclaimed
                                        | EntryState::Skipped
                                )
                            )
                        })
                        .map(|other| other.data_end_offset())
                        .max()
                        .unwrap_or(0);

                    if next_ceiling < trunc.current_len() {
                        let old_len = trunc.current_len();
                        trunc.set_min_keep_offset(next_ceiling).map_err(|e| {
                            ExtractionError::Archive(format!("Tail-truncate ceiling error: {}", e))
                        })?;
                        let reclaimed = trunc.truncate_to(next_ceiling).map_err(|e| {
                            ExtractionError::Archive(format!(
                                "Tail-truncate failed after verifying '{}': {}",
                                entry.name, e
                            ))
                        })?;
                        punched_bytes = punched_bytes.saturating_add(reclaimed);
                        is_reclaimed = true;
                        if reclaimed > 0 {
                            merge_byte_range(&mut all_reclaimed_ranges, next_ceiling, old_len);
                        }
                        tracker.set_tail_truncated_offset(next_ceiling);
                    } else if tracker.manifest.tail_truncated_offset.is_none() {
                        tracker.set_tail_truncated_offset(trunc.current_len());
                    }

                    // 3. Persist `Reclaimed` + updated `tail_truncated_offset` durably.
                    if is_reclaimed {
                        tracker
                            .set_entry_reclaimed(&entry.name)
                            .map_err(|e| ExtractionError::Archive(e.to_string()))?;
                    }
                } else {
                    if let Some(p) = &mut puncher {
                        let punch_res = if stream_punched_bytes > 0 {
                            let entry_end = entry.data_end_offset();
                            p.punch_range_bounded(
                                stream_next_cursor,
                                entry_end,
                                entry.data_offset,
                                entry_end,
                            )
                        } else {
                            let entry_end = entry.data_end_offset();
                            p.punch_range_bounded(
                                entry.data_offset,
                                entry_end,
                                entry.data_offset,
                                entry_end,
                            )
                        };

                        match punch_res {
                            Ok((punched, next_cursor)) if punched > 0 => {
                                punched_bytes = punched_bytes.saturating_add(punched);
                                is_reclaimed = true;
                                final_punched_cursor = Some(next_cursor);
                            }
                            Ok(_) => {}
                            Err(e) => {
                                if matches!(
                                    e,
                                    crate::reclamation::ReclamationError::UnsupportedFilesystem
                                ) {
                                    if !warned_reclamation_unsupported {
                                        warned_reclamation_unsupported = true;
                                        if !params.quiet {
                                            eprintln!("Warning: filesystem does not support sparse hole punching. Archive reclamation is disabled.");
                                        }
                                    }
                                } else if params.verbose {
                                    eprintln!(
                                        "Warning: storage reclamation skipped for '{}': {}",
                                        entry.name, e
                                    );
                                }
                            }
                        }
                    }

                    if let Some(cursor) = final_punched_cursor {
                        tracker.set_entry_last_punched_offset(&entry.name, cursor);
                    }

                    // Atomically update state in tracker (P1-02, P1-01)
                    tracker
                        .set_entry_verified_and_reclaimed(&entry.name, path, is_reclaimed)
                        .map_err(|e| ExtractionError::Archive(e.to_string()))?;
                }

                extracted_files += 1;
                total_uncompressed_bytes += uncompressed_bytes;
                sparse_bytes_saved += sparse_saved;

                // Accurate net footprint right before the final tail punch (subtracts only this session's reclaimed bytes,
                // because initial_archive_phys already excludes prior runs' holes).
                let footprint_pre_tail = params
                    .initial_archive_phys
                    .saturating_sub(current_reclaimed_bytes + stream_punched_bytes)
                    .saturating_add(
                        (current_extracted_bytes + uncompressed_bytes)
                            .saturating_sub(current_sparse_saved + sparse_saved),
                    );
                if footprint_pre_tail > peak_disk_footprint_cell.get() {
                    peak_disk_footprint_cell.set(footprint_pre_tail);
                }

                current_extracted_bytes += uncompressed_bytes;
                current_sparse_saved += sparse_saved;
                current_reclaimed_bytes += punched_bytes;

                if let Ok(avail) = get_free_disk_bytes(params.destination) {
                    record_free_sample(avail);
                }
            }
            Ok(WorkerResult::Directory { path }) => {
                tracker.set_entry_extracted(&entry.name);
                if let Some(ref mut trunc) = tail_truncator {
                    tracker
                        .set_entry_verified(&entry.name, path)
                        .map_err(|e| ExtractionError::Archive(e.to_string()))?;
                    let next_ceiling = params
                        .entries
                        .iter()
                        .filter(|other| {
                            !matches!(
                                tracker.manifest.entries.get(&other.name).map(|r| &r.state),
                                Some(
                                    EntryState::Verified
                                        | EntryState::Reclaimed
                                        | EntryState::Skipped
                                )
                            )
                        })
                        .map(|other| other.data_end_offset())
                        .max()
                        .unwrap_or(0);
                    if next_ceiling < trunc.current_len() {
                        let old_len = trunc.current_len();
                        trunc.set_min_keep_offset(next_ceiling).map_err(|e| {
                            ExtractionError::Archive(format!("Tail-truncate ceiling error: {}", e))
                        })?;
                        let reclaimed = trunc.truncate_to(next_ceiling).map_err(|e| {
                            ExtractionError::Archive(format!(
                                "Tail-truncate failed after directory '{}': {}",
                                entry.name, e
                            ))
                        })?;
                        current_reclaimed_bytes = current_reclaimed_bytes.saturating_add(reclaimed);
                        if reclaimed > 0 {
                            merge_byte_range(&mut all_reclaimed_ranges, next_ceiling, old_len);
                        }
                        tracker.set_tail_truncated_offset(next_ceiling);
                        tracker
                            .set_entry_reclaimed(&entry.name)
                            .map_err(|e| ExtractionError::Archive(e.to_string()))?;
                    }
                } else {
                    tracker
                        .set_entry_verified_and_reclaimed(&entry.name, path, false)
                        .map_err(|e| ExtractionError::Archive(e.to_string()))?;
                }
                created_directories += 1;
            }
            Ok(WorkerResult::Skipped { path }) => {
                tracker
                    .set_entry_skipped(&entry.name, path)
                    .map_err(|e| ExtractionError::Archive(e.to_string()))?;
                skipped_files += 1;
            }
            Err(err) => {
                if matches!(err, ExtractionError::CrcMismatch { .. }) {
                    crc_failures += 1;
                }
                // Transition: EXTRACTING -> FAILED (P0-04)
                let failure_msg = if stream_punched_bytes > 0 {
                    tracker.set_entry_last_punched_offset(&entry.name, stream_next_cursor);
                    format!(
                        "Mid-entry reclamation aborted after punching {} bytes from source entry (last_punched_offset={}, archive entry is partially reclaimed and cannot be re-extracted): {}",
                        stream_punched_bytes, stream_next_cursor, err
                    )
                } else {
                    err.to_string()
                };
                if let Err(persist_err) = tracker.set_entry_failed(&entry.name, failure_msg) {
                    eprintln!(
                        "Warning: failed to persist FAILED state for '{}': {}",
                        entry.name, persist_err
                    );
                }
                let _ = tracker.flush();
                if crc_failures > 0 {
                    let ranges_snap = puncher
                        .as_ref()
                        .map(|p| combined_ranges(&all_reclaimed_ranges, p.reclaimed_ranges()))
                        .unwrap_or_else(|| all_reclaimed_ranges.clone());
                    on_progress(ExtractionProgress {
                        current_entry_index: i + 1,
                        total_entries: params.entries.len(),
                        current_entry_name: entry.name.clone(),
                        bytes_extracted: current_extracted_bytes,
                        total_uncompressed_bytes: params.total_uncompressed_archive_size,
                        sparse_bytes_saved,
                        reclaimed_archive_bytes: params.already_reclaimed_bytes
                            + current_reclaimed_bytes,
                        peak_disk_footprint_bytes: peak_disk_footprint_cell.get(),
                        throughput_mb_per_sec: 0.0,
                        total_compressed_bytes: params.total_compressed_archive_size,
                        archive_physical_bytes: params
                            .initial_archive_phys
                            .saturating_sub(current_reclaimed_bytes),
                        current_entry_bytes: 0,
                        current_entry_total_bytes: entry.uncompressed_size,
                        free_bytes: get_free_disk_bytes(params.destination).ok(),
                        net_overhead_bytes: None,
                        min_free_bytes: params.min_free_bytes,
                        max_disk_overhead: params.max_disk_overhead,
                        elapsed_secs: params.start_time.elapsed().as_secs_f64(),
                        archive_file_size: params.archive_file_size,
                        central_directory_offset: params.central_directory_offset,
                        central_directory_size: params.central_directory_size,
                        active_read_range: Some((entry.data_offset, entry.data_end_offset())),
                        reclaimed_ranges: ranges_snap,
                        crc_failures,
                        is_paused: false,
                    });
                }
                return Err(err);
            }
        }
        let elapsed_secs = params.start_time.elapsed().as_secs_f64();
        let newly_extracted =
            current_extracted_bytes.saturating_sub(params.already_extracted_bytes);
        let live_throughput = if elapsed_secs > 0.0 {
            (newly_extracted as f64 / 1_048_576.0) / elapsed_secs
        } else {
            0.0
        };
        let free_now = get_free_disk_bytes(params.destination).ok();
        let net_overhead = match (baseline_free_bytes, free_now) {
            (Some(base), Some(avail)) => Some(base.saturating_sub(avail)),
            _ => None,
        };
        let ranges_snap = puncher
            .as_ref()
            .map(|p| {
                for &(s, e) in p.reclaimed_ranges() {
                    merge_byte_range(&mut all_reclaimed_ranges, s, e);
                }
                all_reclaimed_ranges.clone()
            })
            .unwrap_or_else(|| all_reclaimed_ranges.clone());
        on_progress(ExtractionProgress {
            current_entry_index: i + 1,
            total_entries: params.entries.len(),
            current_entry_name: entry.name.clone(),
            bytes_extracted: current_extracted_bytes,
            total_uncompressed_bytes: params.total_uncompressed_archive_size,
            sparse_bytes_saved,
            reclaimed_archive_bytes: params.already_reclaimed_bytes + current_reclaimed_bytes,
            peak_disk_footprint_bytes: peak_disk_footprint_cell.get(),
            throughput_mb_per_sec: live_throughput,
            total_compressed_bytes: params.total_compressed_archive_size,
            archive_physical_bytes: params
                .initial_archive_phys
                .saturating_sub(current_reclaimed_bytes),
            current_entry_bytes: entry.uncompressed_size,
            current_entry_total_bytes: entry.uncompressed_size,
            free_bytes: free_now,
            net_overhead_bytes: net_overhead,
            min_free_bytes: params.min_free_bytes,
            max_disk_overhead: params.max_disk_overhead,
            elapsed_secs,
            archive_file_size: params.archive_file_size,
            central_directory_offset: params.central_directory_offset,
            central_directory_size: params.central_directory_size,
            active_read_range: if i + 1 < params.entries.len() {
                let next_e = &params.entries[i + 1];
                Some((next_e.data_offset, next_e.data_end_offset()))
            } else {
                None
            },
            reclaimed_ranges: ranges_snap,
            crc_failures,
            is_paused: false,
        });
    }

    // Flush any pending checkpointed writes to disk (P1-01)
    tracker
        .flush()
        .map_err(|e| ExtractionError::Archive(e.to_string()))?;

    let duration = params.start_time.elapsed();
    let secs = duration.as_secs_f64();
    let newly_extracted = current_extracted_bytes.saturating_sub(params.already_extracted_bytes);
    let throughput_mb_per_sec = if secs > 0.0 {
        (newly_extracted as f64 / 1_048_576.0) / secs
    } else {
        0.0
    };
    let reclaimed_archive_bytes = params.already_reclaimed_bytes
        + puncher
            .as_ref()
            .map(|p| p.total_reclaimed_bytes())
            .unwrap_or(0)
        + tail_truncator
            .as_ref()
            .map(|t| t.total_reclaimed_bytes())
            .unwrap_or(0);
    let final_free_bytes = get_free_disk_bytes(params.destination).ok();
    if let Some(f) = final_free_bytes {
        record_free_sample(f);
    }
    let min_free_bytes_observed = min_free_observed_cell.get();
    let peak_net_overhead_bytes = match (baseline_free_bytes, min_free_bytes_observed) {
        (Some(base), Some(min_f)) => Some(base.saturating_sub(min_f)),
        _ => None,
    };
    let mut archive_deleted = false;
    let mut diagnostic_hint = if secs >= 30.0 && throughput_mb_per_sec < 80.0 {
        Some(format!(
            "Average throughput was {:.1} MB/s over {:.0}s (likely I/O-bound). Try a larger --stream-reclaim-interval (e.g. 64MiB/128MiB), check SSD SLC cache saturation, or consider excluding the destination folder from Windows Defender real-time scanning.",
            throughput_mb_per_sec, secs
        ))
    } else {
        None
    };

    if params.delete_archive_after_verify {
        if skipped_files > 0 || filtered_out_entries > 0 {
            let msg = format!(
                "Archive was NOT deleted because {} entries were skipped ({} filtered out).",
                skipped_files, filtered_out_entries
            );
            diagnostic_hint = Some(match diagnostic_hint {
                Some(prev) => format!("{} {}", prev, msg),
                None => msg,
            });
        } else {
            let failures = tracker.verify_extracted_output();
            if !failures.is_empty() {
                return Err(ExtractionError::Archive(format!(
                    "Post-extraction verification failed ({} failure(s)); source archive was NOT deleted.",
                    failures.len()
                )));
            }
            drop(tail_truncator);
            drop(puncher);
            drop(archive_file);
            if params.archive_path.exists() {
                std::fs::remove_file(params.archive_path).map_err(|e| ExtractionError::Io {
                    entry: params.archive_path.to_string_lossy().to_string(),
                    source: e,
                })?;
                archive_deleted = true;
            }
        }
    }

    let final_archive_physical_bytes = if archive_deleted {
        Some(0)
    } else {
        get_physical_allocated_bytes(params.archive_path).ok()
    };

    Ok(ExtractionSummary {
        job_id: tracker.manifest.job_id.clone(),
        archive_path: params.archive_path.to_path_buf(),
        destination: params.destination.to_path_buf(),
        manifest_path: params.manifest_path.to_path_buf(),
        total_entries: params.entries.len(),
        extracted_files,
        skipped_files,
        created_directories,
        total_uncompressed_bytes,
        sparse_bytes_saved,
        reclaimed_archive_bytes,
        peak_disk_footprint_bytes: peak_disk_footprint_cell.get(),
        throughput_mb_per_sec,
        duration,
        baseline_free_bytes,
        min_free_bytes_observed,
        final_free_bytes,
        peak_net_overhead_bytes,
        final_archive_physical_bytes,
        elapsed_secs: secs,
        archive_deleted,
        diagnostic_hint,
        dry_run: false,
        filtered_out_entries,
    })
}

pub struct ExtractionEngine;

fn map_inspect_error(err: anyhow::Error) -> ExtractionError {
    let msg = err.to_string();
    let lower = msg.to_ascii_lowercase();
    if lower.contains("not enabled in this build") {
        if lower.contains("--features rar") {
            return ExtractionError::RarFeatureDisabled;
        }
        if lower.contains("--features tar") {
            return ExtractionError::TarFeatureDisabled;
        }
        if lower.contains("--features sevenz") {
            return ExtractionError::SevenZFeatureDisabled;
        }
        if lower.contains("--features zip-aes") {
            return ExtractionError::WinZipAesFeatureDisabled;
        }
    }
    if lower.contains("encrypted headers")
        || lower.contains("(-hp)")
        || lower.contains("-mhe")
        || lower.contains("header or data")
        || lower.contains("is encrypted") && lower.contains("supply a password")
    {
        ExtractionError::EncryptedHeaders { message: msg }
    } else {
        ExtractionError::Archive(format!("Failed to inspect archive: {}", msg))
    }
}

/// Resolves the active in-place reclamation mode for an extraction or resume run.
///
/// Enforces all safety rejections for `ReclaimMode::TailTruncate`, encrypted ZIPs,
/// active selective filters, and non-reclaimable formats BEFORE touching disk.
#[allow(clippy::too_many_arguments)]
fn resolve_reclaim_mode(
    archive_path: &Path,
    inspection: &ArchiveInspection,
    reclaim_archive: bool,
    stream_reclaim: bool,
    requested_mode: ReclaimMode,
    has_filters: bool,
    force_tail_truncate: bool,
) -> Result<Option<ReclaimMode>, ExtractionError> {
    if !reclaim_archive {
        return Ok(None);
    }

    if has_filters {
        return Err(ExtractionError::UnsupportedReclaim {
            reason: "In-place reclamation cannot be used with --include/--exclude selective filters because unselected entries would be destroyed".to_string(),
        });
    }

    let has_encrypted =
        inspection.has_encrypted_headers || inspection.entries.iter().any(|e| e.is_encrypted());

    if inspection.format.is_zip() && has_encrypted {
        return Err(ExtractionError::UnsupportedReclaim {
            reason:
                "In-place reclamation and tail-truncation are disabled for encrypted ZIP archives"
                    .to_string(),
        });
    }

    if force_tail_truncate {
        if stream_reclaim {
            return Err(ExtractionError::UnsupportedStreamReclaim {
                reason:
                    "Streaming mid-entry reclamation is not compatible with tail-truncation mode"
                        .to_string(),
            });
        }
        return Ok(Some(ReclaimMode::TailTruncate));
    }

    if requested_mode == ReclaimMode::TailTruncate {
        if stream_reclaim {
            return Err(ExtractionError::UnsupportedStreamReclaim {
                reason: "Streaming mid-entry reclamation (--stream-reclaim) cannot be combined with tail-truncate mode".to_string(),
            });
        }
        if !inspection.format.is_zip() {
            return Err(ExtractionError::UnsupportedReclaim {
                reason: format!(
                    "Tail-truncation reclamation is only supported for ZIP archives (got {})",
                    inspection.format.display_name()
                ),
            });
        }
        if has_encrypted {
            return Err(ExtractionError::UnsupportedReclaim {
                reason: "Tail-truncation reclamation is not supported for encrypted archives"
                    .to_string(),
            });
        }
        if inspection.has_overlapping_entries {
            return Err(ExtractionError::UnsupportedReclaim {
                reason: "Tail-truncation reclamation cannot be safely performed on overlapping archive entries".to_string(),
            });
        }
        if !inspection.tail_truncate_supported() {
            return Err(ExtractionError::UnsupportedReclaim {
                reason: inspection
                    .reclaim_blocked_reason
                    .clone()
                    .unwrap_or_else(|| {
                        "Tail-truncation reclamation is not supported for this archive".to_string()
                    }),
            });
        }
        return Ok(Some(ReclaimMode::TailTruncate));
    }

    if requested_mode == ReclaimMode::Auto
        && !stream_reclaim
        && !has_encrypted
        && inspection.tail_truncate_supported()
        && supports_sparse_files(archive_path) == Some(false)
    {
        return Ok(Some(ReclaimMode::TailTruncate));
    }

    Ok(Some(ReclaimMode::HolePunch))
}

#[allow(clippy::too_many_arguments)]
fn validate_extraction_preflight(
    archive_path: &Path,
    inspection: &ArchiveInspection,
    reclaim_archive: bool,
    stream_reclaim: bool,
    effective_stream_reclaim: bool,
    requested_reclaim_mode: ReclaimMode,
    has_filters: bool,
    max_entries: Option<usize>,
    max_total_size: Option<u64>,
    has_password: bool,
    force_tail_truncate: bool,
) -> Result<Option<ReclaimMode>, ExtractionError> {
    // Security check: stream_reclaim requires reclaim_archive
    if stream_reclaim && !reclaim_archive {
        return Err(ExtractionError::Archive(
            "--stream-reclaim requires --reclaim-archive to be enabled".to_string(),
        ));
    }

    // Security check: encrypted archive headers (-hp / -mhe=on)
    if inspection.has_encrypted_headers
        && !((inspection.format.is_rar() || inspection.format.is_sevenz()) && has_password)
    {
        let message = inspection
            .reclaim_blocked_reason
            .clone()
            .unwrap_or_else(|| "Archive has encrypted headers (-hp/-mhe)".to_string());
        return Err(ExtractionError::EncryptedHeaders { message });
    }

    // Fail closed before creating destination files or manifests if any entry is encrypted
    // and no password was supplied (RAR, ZIP, and 7-Zip).
    if !has_password {
        if let Some(enc_entry) = inspection.entries.iter().find(|e| e.is_encrypted()) {
            return Err(ExtractionError::EncryptedEntry {
                entry: enc_entry.name.clone(),
            });
        }
    }

    // Resolve and validate reclamation strategy (blocks filters + reclaim, encrypted ZIP reclaim,
    // invalid TailTruncate targets, etc.)
    let resolved_mode = resolve_reclaim_mode(
        archive_path,
        inspection,
        reclaim_archive,
        effective_stream_reclaim,
        requested_reclaim_mode,
        has_filters,
        force_tail_truncate,
    )?;

    // Security check: entry-level in-place reclamation safety gate
    if reclaim_archive && !inspection.reclaim_supported {
        let reason = if inspection.has_overlapping_entries && !inspection.format.is_rar() {
            "Archive contains overlapping compressed data streams (e.g. Fifield non-linear zip bomb). In-place reclamation cannot be safely performed on overlapping entries.".to_string()
        } else {
            inspection.reclaim_blocked_reason.clone().unwrap_or_else(|| {
                if inspection.has_overlapping_entries {
                    "Archive contains overlapping compressed data streams (e.g. Fifield non-linear zip bomb). In-place reclamation cannot be safely performed on overlapping entries.".to_string()
                } else {
                    "In-place reclamation is not supported for this archive".to_string()
                }
            })
        };
        return Err(ExtractionError::UnsupportedReclaim { reason });
    }

    // Security check: intra-entry streaming reclamation safety gate
    if effective_stream_reclaim && !inspection.stream_reclaim_supported {
        let reason = if inspection.format.is_rar() {
            if inspection.reclaim_supported {
                "Streaming mid-entry reclamation is not supported for this RAR archive (requires non-solid, single-volume, unencrypted, non-split RAR5); use entry-level --reclaim-archive instead.".to_string()
            } else {
                format!(
                    "Streaming mid-entry reclamation is not supported for RAR archives ({}).",
                    inspection
                        .reclaim_blocked_reason
                        .as_deref()
                        .unwrap_or("reclamation disabled")
                )
            }
        } else {
            inspection
                .reclaim_blocked_reason
                .clone()
                .unwrap_or_else(|| {
                    "Streaming mid-entry reclamation is not supported for this archive.".to_string()
                })
        };
        return Err(ExtractionError::UnsupportedStreamReclaim { reason });
    }

    // Security check: Resource limits
    if let Some(max_entries) = max_entries {
        if inspection.total_entries > max_entries {
            return Err(ExtractionError::ResourceLimitExceeded(format!(
                "Archive contains {} entries, exceeding configured limit of {}",
                inspection.total_entries, max_entries
            )));
        }
    }

    if let Some(max_total) = max_total_size {
        if inspection.total_uncompressed_size > max_total {
            return Err(ExtractionError::ResourceLimitExceeded(format!(
                "Total uncompressed archive size is {} bytes, exceeding configured limit of {} bytes",
                inspection.total_uncompressed_size, max_total
            )));
        }
    }

    Ok(resolved_mode)
}

/// Validates preflight, globs, security path checks, device nodes, symlink traversal,
/// resource limits, and destination collisions without performing ANY filesystem writes.
#[allow(clippy::too_many_arguments)]
fn run_dry_run(
    archive_path: &Path,
    raw_destination: &Path,
    manifest_path: PathBuf,
    job_id: String,
    inspection: &ArchiveInspection,
    collision_policy: CollisionPolicy,
    max_compression_ratio: f64,
    max_file_size: Option<u64>,
    matcher: &SelectionMatcher,
    start_time: Instant,
) -> Result<ExtractionSummary, ExtractionError> {
    let dest_exists = raw_destination.exists();
    let dest_root = if dest_exists {
        raw_destination
            .canonicalize()
            .unwrap_or_else(|_| raw_destination.to_path_buf())
    } else {
        raw_destination.to_path_buf()
    };

    let mut extracted_files = 0usize;
    let mut skipped_files = 0usize;
    let mut filtered_out_entries = 0usize;
    let mut created_directories = 0usize;
    let mut total_uncompressed_bytes = 0u64;

    for entry in &inspection.entries {
        if !matcher.matches(&entry.name) {
            filtered_out_entries += 1;
            skipped_files += 1;
            continue;
        }

        if let Err(reason) = check_forbidden_device_type(entry.external_attributes) {
            return Err(ExtractionError::ForbiddenDeviceType {
                entry: entry.name.clone(),
                reason,
            });
        }

        let sanitized =
            sanitize_entry_path(&entry.name).map_err(|e| ExtractionError::Security {
                entry: entry.name.clone(),
                source: e,
            })?;
        let target_path =
            resolve_safe_dest(&dest_root, &sanitized).map_err(|e| ExtractionError::Security {
                entry: entry.name.clone(),
                source: e,
            })?;

        if dest_exists {
            check_symlink_traversal(&dest_root, &sanitized).map_err(|e| {
                ExtractionError::Security {
                    entry: entry.name.clone(),
                    source: e,
                }
            })?;
        }

        if entry.is_dir {
            created_directories += 1;
            continue;
        }

        if let Some(max_file) = max_file_size {
            if entry.uncompressed_size > max_file {
                return Err(ExtractionError::ResourceLimitExceeded(format!(
                    "Entry '{}' uncompressed size is {} bytes, exceeding configured limit of {} bytes",
                    entry.name, entry.uncompressed_size, max_file
                )));
            }
        }

        if !entry.is_symlink && entry.compressed_size > 0 && max_compression_ratio > 0.0 {
            let ratio = entry.uncompressed_size as f64 / entry.compressed_size as f64;
            let limit =
                effective_max_compression_ratio(entry.uncompressed_size, max_compression_ratio);
            if ratio > limit {
                return Err(ExtractionError::SuspiciousCompressionRatio {
                    entry: entry.name.clone(),
                    ratio,
                    limit,
                });
            }
        }

        if dest_exists {
            match collision_policy.resolve_collision(&target_path) {
                Ok(Some(_)) => {
                    extracted_files += 1;
                    total_uncompressed_bytes =
                        total_uncompressed_bytes.saturating_add(entry.uncompressed_size);
                }
                Ok(None) => {
                    skipped_files += 1;
                }
                Err(_) => {
                    return Err(ExtractionError::DestinationCollision {
                        entry: entry.name.clone(),
                        path: target_path,
                    });
                }
            }
        } else {
            extracted_files += 1;
            total_uncompressed_bytes =
                total_uncompressed_bytes.saturating_add(entry.uncompressed_size);
        }
    }

    let duration = start_time.elapsed();
    Ok(ExtractionSummary {
        job_id,
        archive_path: archive_path.to_path_buf(),
        destination: raw_destination.to_path_buf(),
        manifest_path,
        total_entries: inspection.total_entries,
        extracted_files,
        skipped_files,
        created_directories,
        total_uncompressed_bytes,
        sparse_bytes_saved: 0,
        reclaimed_archive_bytes: 0,
        peak_disk_footprint_bytes: 0,
        throughput_mb_per_sec: 0.0,
        duration,
        baseline_free_bytes: get_free_disk_bytes(raw_destination).ok(),
        min_free_bytes_observed: None,
        final_free_bytes: None,
        peak_net_overhead_bytes: None,
        final_archive_physical_bytes: get_physical_allocated_bytes(archive_path).ok(),
        elapsed_secs: duration.as_secs_f64(),
        archive_deleted: false,
        diagnostic_hint: None,
        dry_run: true,
        filtered_out_entries,
    })
}

#[cfg(any(feature = "tar", feature = "sevenz"))]
struct StreamPassParams<'a> {
    archive_path: &'a Path,
    destination: &'a Path,
    manifest_path: &'a Path,
    entries: &'a [crate::archive::ArchiveEntryMetadata],
    total_uncompressed_archive_size: u64,
    total_compressed_archive_size: u64,
    collision_policy: CollisionPolicy,
    enable_sparse: bool,
    max_compression_ratio: f64,
    max_file_size: Option<u64>,
    max_total_size: Option<u64>,
    verbose: bool,
    quiet: bool,
    start_time: Instant,
    initial_archive_phys: u64,
    already_extracted_bytes: u64,
    delete_archive_after_verify: bool,
    min_free_bytes: Option<u64>,
    max_disk_overhead: Option<u64>,
    initial_dest_free_bytes: Option<u64>,
    initial_archive_free_bytes: Option<u64>,
    archive_file_size: u64,
    cancel_token: Option<Arc<AtomicBool>>,
    pause_token: Option<Arc<AtomicBool>>,
    has_password: bool,
    matcher: &'a SelectionMatcher,
}

#[cfg(any(feature = "tar", feature = "sevenz"))]
enum ActiveStreamEntry {
    File {
        idx: usize,
        handle: SafeEntrySinkHandle,
    },
    Symlink {
        idx: usize,
        target_path: PathBuf,
        handle: BoundedSymlinkHandle,
    },
}

#[cfg(any(feature = "tar", feature = "sevenz"))]
impl ActiveStreamEntry {
    fn idx(&self) -> usize {
        match self {
            ActiveStreamEntry::File { idx, .. } | ActiveStreamEntry::Symlink { idx, .. } => *idx,
        }
    }

    fn cleanup_on_error(self) -> Option<ExtractionError> {
        match self {
            ActiveStreamEntry::File { handle, .. } => handle.cleanup_on_error(),
            ActiveStreamEntry::Symlink { .. } => None,
        }
    }
}

#[cfg(any(feature = "tar", feature = "sevenz"))]
struct StreamPassState {
    current_extracted_bytes: u64,
    peak_disk_footprint: u64,
    baseline_free_bytes: Option<u64>,
    min_free_observed: Option<u64>,
    extracted_files: usize,
    skipped_files: usize,
    filtered_out_entries: usize,
    created_directories: usize,
    crc_failures: usize,
    total_uncompressed_bytes: u64,
    sparse_bytes_saved: u64,
}

#[cfg(any(feature = "tar", feature = "sevenz"))]
impl StreamPassState {
    fn new(params: &StreamPassParams<'_>) -> Self {
        Self {
            current_extracted_bytes: params.already_extracted_bytes,
            peak_disk_footprint: params
                .initial_archive_phys
                .saturating_add(params.already_extracted_bytes),
            baseline_free_bytes: params.initial_dest_free_bytes,
            min_free_observed: params.initial_dest_free_bytes,
            extracted_files: 0,
            skipped_files: 0,
            filtered_out_entries: 0,
            created_directories: 0,
            crc_failures: 0,
            total_uncompressed_bytes: 0,
            sparse_bytes_saved: 0,
        }
    }

    fn record_free(&mut self, avail: u64) {
        match self.min_free_observed {
            Some(prev) if avail < prev => self.min_free_observed = Some(avail),
            None => self.min_free_observed = Some(avail),
            _ => {}
        }
    }

    fn emit_progress<F: FnMut(ExtractionProgress)>(
        &mut self,
        params: &StreamPassParams<'_>,
        idx: usize,
        current_entry_bytes: u64,
        is_paused: bool,
        on_progress: &mut F,
    ) {
        let entry = &params.entries[idx];
        let elapsed_secs = params.start_time.elapsed().as_secs_f64();
        let newly = self
            .current_extracted_bytes
            .saturating_sub(params.already_extracted_bytes);
        let live_mb_s = if elapsed_secs > 0.0 {
            (newly as f64 / 1_048_576.0) / elapsed_secs
        } else {
            0.0
        };
        let free_now = get_free_disk_bytes(params.destination).ok();
        if let Some(avail) = free_now {
            self.record_free(avail);
        }
        let net_overhead = match (self.baseline_free_bytes, free_now) {
            (Some(base), Some(avail)) => Some(base.saturating_sub(avail)),
            _ => None,
        };
        on_progress(ExtractionProgress {
            current_entry_index: idx + 1,
            total_entries: params.entries.len(),
            current_entry_name: entry.name.clone(),
            bytes_extracted: self.current_extracted_bytes,
            total_uncompressed_bytes: params.total_uncompressed_archive_size,
            sparse_bytes_saved: self.sparse_bytes_saved,
            reclaimed_archive_bytes: 0,
            peak_disk_footprint_bytes: self.peak_disk_footprint,
            throughput_mb_per_sec: live_mb_s,
            total_compressed_bytes: params.total_compressed_archive_size,
            archive_physical_bytes: params.initial_archive_phys,
            current_entry_bytes,
            current_entry_total_bytes: entry.uncompressed_size,
            free_bytes: free_now,
            net_overhead_bytes: net_overhead,
            min_free_bytes: params.min_free_bytes,
            max_disk_overhead: params.max_disk_overhead,
            elapsed_secs,
            archive_file_size: params.archive_file_size,
            central_directory_offset: params.archive_file_size,
            central_directory_size: 0,
            active_read_range: None,
            reclaimed_ranges: Vec::new(),
            crc_failures: self.crc_failures,
            is_paused,
        });
    }
}

#[cfg(any(feature = "tar", feature = "sevenz"))]
fn finalize_active_stream_entry<F: FnMut(ExtractionProgress)>(
    active_entry: ActiveStreamEntry,
    params: &StreamPassParams<'_>,
    state: &mut StreamPassState,
    tracker: &mut StateTracker,
    on_progress: &mut F,
) -> Result<(), ExtractionError> {
    let idx = active_entry.idx();
    let entry = &params.entries[idx];

    match active_entry {
        ActiveStreamEntry::File { handle, .. } => {
            let finalized = handle.finalize()?;
            tracker.set_entry_blake3(&entry.name, &finalized.blake3_hex);
            tracker.set_entry_extracted(&entry.name);
            tracker
                .set_entry_verified_and_reclaimed(&entry.name, finalized.path.clone(), false)
                .map_err(|e| ExtractionError::Archive(e.to_string()))?;

            state.extracted_files += 1;
            state.total_uncompressed_bytes += finalized.uncompressed_bytes;
            state.sparse_bytes_saved += finalized.sparse_bytes_saved;
            state.current_extracted_bytes += finalized.uncompressed_bytes;
            let fp = params.initial_archive_phys.saturating_add(
                state
                    .current_extracted_bytes
                    .saturating_sub(state.sparse_bytes_saved),
            );
            if fp > state.peak_disk_footprint {
                state.peak_disk_footprint = fp;
            }
        }
        ActiveStreamEntry::Symlink {
            target_path,
            handle,
            ..
        } => {
            let target_bytes = handle.into_bytes()?;
            let created =
                create_safe_symlink(params.destination, entry, target_path, &target_bytes)?;
            let target_str = std::str::from_utf8(&target_bytes).map_err(|_| {
                ExtractionError::Archive(format!(
                    "Symlink target for entry '{}' is not valid UTF-8",
                    entry.name
                ))
            })?;
            tracker.set_entry_symlink_target(&entry.name, target_str);
            tracker.set_entry_extracted(&entry.name);
            tracker
                .set_entry_verified_and_reclaimed(&entry.name, created, false)
                .map_err(|e| ExtractionError::Archive(e.to_string()))?;
            state.extracted_files += 1;
            state.total_uncompressed_bytes += entry.uncompressed_size;
            state.current_extracted_bytes += entry.uncompressed_size;
        }
    }

    state.emit_progress(params, idx, entry.uncompressed_size, false, on_progress);
    Ok(())
}

#[cfg(any(feature = "tar", feature = "sevenz"))]
enum StreamDecision {
    Extract(Box<dyn std::io::Write>),
    Skip,
    Stop,
}

#[cfg(any(feature = "tar", feature = "sevenz"))]
#[allow(clippy::too_many_arguments)]
fn decide_stream_entry<F: FnMut(ExtractionProgress)>(
    raw_idx: usize,
    entry_name: &str,
    active: &mut Option<ActiveStreamEntry>,
    fatal_error: &mut Option<(Option<usize>, ExtractionError)>,
    params: &StreamPassParams<'_>,
    state: &mut StreamPassState,
    tracker: &mut StateTracker,
    on_progress: &mut F,
) -> StreamDecision {
    let total_entries = params.entries.len();

    if let Some(prev) = active.take() {
        let prev_idx = prev.idx();
        if let Err(err) = finalize_active_stream_entry(prev, params, state, tracker, on_progress) {
            *fatal_error = Some((Some(prev_idx), err));
            return StreamDecision::Stop;
        }
    }

    if let Some(ref cancel) = params.cancel_token {
        if cancel.load(Ordering::Relaxed) {
            *fatal_error = Some((
                None,
                ExtractionError::Archive("Extraction cancelled by user".to_string()),
            ));
            return StreamDecision::Stop;
        }
    }

    // Match by entry name first because streaming readers (e.g. sevenz-rust2) can yield
    // entries in solid-block order rather than header-table index order.
    let idx = params
        .entries
        .iter()
        .position(|e| e.name == entry_name)
        .unwrap_or(raw_idx);
    let Some(entry) = params.entries.get(idx) else {
        *fatal_error = Some((
            None,
            ExtractionError::Archive(format!(
                "Archive entry '{}' (index {}) not found in inspection table (expected {})",
                entry_name, raw_idx, total_entries
            )),
        ));
        return StreamDecision::Stop;
    };

    if let Some(ref pause) = params.pause_token {
        if pause.load(Ordering::Relaxed) {
            let _ = tracker.flush();
            state.emit_progress(params, idx, 0, true, on_progress);
            while pause.load(Ordering::Relaxed) {
                if let Some(ref cancel) = params.cancel_token {
                    if cancel.load(Ordering::Relaxed) {
                        *fatal_error = Some((
                            None,
                            ExtractionError::Archive("Extraction cancelled by user".to_string()),
                        ));
                        return StreamDecision::Stop;
                    }
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }

    if !params.matcher.matches(&entry.name) {
        state.filtered_out_entries += 1;
        state.skipped_files += 1;
        return StreamDecision::Skip;
    }

    if params.collision_policy != CollisionPolicy::Overwrite
        && params.collision_policy != CollisionPolicy::Rename
    {
        if let Some(record) = tracker.manifest.entries.get(&entry.name) {
            if matches!(record.state, EntryState::Verified | EntryState::Reclaimed) {
                if params.verbose && !params.quiet {
                    println!(
                        "[{}/{}] (Verified) Skipping: {}",
                        idx + 1,
                        total_entries,
                        entry.name
                    );
                }
                if !entry.is_dir {
                    state.extracted_files += 1;
                    state.total_uncompressed_bytes += entry.uncompressed_size;
                } else {
                    state.created_directories += 1;
                }
                return StreamDecision::Skip;
            } else if matches!(record.state, EntryState::Skipped) {
                state.skipped_files += 1;
                return StreamDecision::Skip;
            }
        }
    }

    if params.verbose && !params.quiet {
        println!("[{}/{}] Extracting: {}", idx + 1, total_entries, entry.name);
    }

    if let Err(err) = check_disk_space_guardrails(
        params.destination,
        Some(params.archive_path),
        params.min_free_bytes,
        params.max_disk_overhead,
        params.initial_dest_free_bytes,
        params.initial_archive_free_bytes,
    ) {
        *fatal_error = Some((Some(idx), err));
        return StreamDecision::Stop;
    }

    tracker.set_entry_extracting(&entry.name);

    let remaining_total_bytes = params
        .max_total_size
        .map(|max_t| max_t.saturating_sub(state.total_uncompressed_bytes));

    let limits = EntrySinkLimits {
        max_compression_ratio: params.max_compression_ratio,
        max_file_size: params.max_file_size,
        remaining_total_bytes,
        enable_sparse: params.enable_sparse,
        free_check_path: params.destination.to_path_buf(),
        archive_free_check_path: Some(params.archive_path.to_path_buf()),
        min_free_bytes: params.min_free_bytes,
        max_disk_overhead: params.max_disk_overhead,
        initial_free_bytes: params.initial_dest_free_bytes,
        initial_archive_free_bytes: params.initial_archive_free_bytes,
        cancel_token: params.cancel_token.clone(),
        pause_token: params.pause_token.clone(),
    };

    match prepare_safe_entry_with_options(
        entry,
        params.destination,
        params.collision_policy,
        limits,
        params.has_password,
    ) {
        Ok(PreparedEntry::Directory { path }) => {
            tracker.set_entry_extracted(&entry.name);
            if let Err(e) = tracker.set_entry_verified_and_reclaimed(&entry.name, path, false) {
                *fatal_error = Some((Some(idx), ExtractionError::Archive(e.to_string())));
                return StreamDecision::Stop;
            }
            state.created_directories += 1;
            state.emit_progress(params, idx, 0, false, on_progress);
            StreamDecision::Skip
        }
        Ok(PreparedEntry::Skipped { path }) => {
            if let Err(e) = tracker.set_entry_skipped(&entry.name, path) {
                *fatal_error = Some((Some(idx), ExtractionError::Archive(e.to_string())));
                return StreamDecision::Stop;
            }
            state.skipped_files += 1;
            state.emit_progress(params, idx, 0, false, on_progress);
            StreamDecision::Skip
        }
        Ok(PreparedEntry::Symlink { target_path }) => {
            if let Some(ref target_str) = entry.symlink_target {
                match create_safe_symlink(
                    params.destination,
                    entry,
                    target_path,
                    target_str.as_bytes(),
                ) {
                    Ok(created) => {
                        tracker.set_entry_symlink_target(&entry.name, target_str);
                        tracker.set_entry_extracted(&entry.name);
                        if let Err(e) =
                            tracker.set_entry_verified_and_reclaimed(&entry.name, created, false)
                        {
                            *fatal_error =
                                Some((Some(idx), ExtractionError::Archive(e.to_string())));
                            return StreamDecision::Stop;
                        }
                        state.extracted_files += 1;
                        state.total_uncompressed_bytes += entry.uncompressed_size;
                        state.current_extracted_bytes += entry.uncompressed_size;
                        state.emit_progress(
                            params,
                            idx,
                            entry.uncompressed_size,
                            false,
                            on_progress,
                        );
                        StreamDecision::Skip
                    }
                    Err(err) => {
                        *fatal_error = Some((Some(idx), err));
                        StreamDecision::Stop
                    }
                }
            } else {
                let (writer, handle) = BoundedSymlinkWriter::new(4096);
                *active = Some(ActiveStreamEntry::Symlink {
                    idx,
                    target_path,
                    handle,
                });
                StreamDecision::Extract(Box::new(writer))
            }
        }
        Ok(PreparedEntry::File { sink, handle }) => {
            *active = Some(ActiveStreamEntry::File { idx, handle });
            StreamDecision::Extract(Box::new(sink))
        }
        Err(err) => {
            *fatal_error = Some((Some(idx), err));
            StreamDecision::Stop
        }
    }
}

#[cfg(any(feature = "tar", feature = "sevenz"))]
#[allow(clippy::too_many_arguments)]
fn finish_stream_pass<F: FnMut(ExtractionProgress)>(
    pass_ok: Result<bool, anyhow::Error>,
    label: &str,
    mut active: Option<ActiveStreamEntry>,
    mut fatal_error: Option<(Option<usize>, ExtractionError)>,
    params: &StreamPassParams<'_>,
    mut state: StreamPassState,
    tracker: &mut StateTracker,
    on_progress: &mut F,
) -> Result<ExtractionSummary, ExtractionError> {
    if let Some((failed_idx_opt, err)) = fatal_error.take() {
        if let Some(leftover) = active.take() {
            let _ = leftover.cleanup_on_error();
        }
        if matches!(err, ExtractionError::CrcMismatch { .. }) {
            state.crc_failures += 1;
        }
        if let Some(failed_idx) = failed_idx_opt {
            if let Some(entry) = params.entries.get(failed_idx) {
                let _ = tracker.set_entry_failed(&entry.name, err.to_string());
                if state.crc_failures > 0 {
                    state.emit_progress(params, failed_idx, 0, false, on_progress);
                }
            }
        }
        let _ = tracker.flush();
        return Err(err);
    }

    match pass_ok {
        Ok(true) => {
            if let Some(last) = active.take() {
                let last_idx = last.idx();
                if let Err(err) =
                    finalize_active_stream_entry(last, params, &mut state, tracker, on_progress)
                {
                    if matches!(err, ExtractionError::CrcMismatch { .. }) {
                        state.crc_failures += 1;
                    }
                    if let Some(entry) = params.entries.get(last_idx) {
                        let _ = tracker.set_entry_failed(&entry.name, err.to_string());
                        if state.crc_failures > 0 {
                            state.emit_progress(params, last_idx, 0, false, on_progress);
                        }
                    }
                    let _ = tracker.flush();
                    return Err(err);
                }
            }
        }
        Ok(false) => {
            if let Some(leftover) = active.take() {
                let _ = leftover.cleanup_on_error();
            }
            let _ = tracker.flush();
            return Err(ExtractionError::Archive(format!(
                "{} extraction stopped before completion",
                label
            )));
        }
        Err(pass_err) => {
            let mut failed_idx_opt = None;
            let mut sink_err = None;
            if let Some(leftover) = active.take() {
                failed_idx_opt = Some(leftover.idx());
                sink_err = leftover.cleanup_on_error();
            }
            let err = sink_err.unwrap_or_else(|| {
                ExtractionError::Archive(format!("{} extraction failed: {}", label, pass_err))
            });
            if matches!(err, ExtractionError::CrcMismatch { .. })
                || err.to_string().to_ascii_lowercase().contains("crc")
            {
                state.crc_failures += 1;
            }
            if let Some(failed_idx) = failed_idx_opt {
                if let Some(entry) = params.entries.get(failed_idx) {
                    let _ = tracker.set_entry_failed(&entry.name, err.to_string());
                    if state.crc_failures > 0 {
                        state.emit_progress(params, failed_idx, 0, false, on_progress);
                    }
                }
            }
            let _ = tracker.flush();
            return Err(err);
        }
    }

    tracker
        .flush()
        .map_err(|e| ExtractionError::Archive(e.to_string()))?;

    let duration = params.start_time.elapsed();
    let secs = duration.as_secs_f64();
    let newly_extracted = state
        .current_extracted_bytes
        .saturating_sub(params.already_extracted_bytes);
    let throughput_mb_per_sec = if secs > 0.0 {
        (newly_extracted as f64 / 1_048_576.0) / secs
    } else {
        0.0
    };
    let final_free_bytes = get_free_disk_bytes(params.destination).ok();
    if let Some(f) = final_free_bytes {
        state.record_free(f);
    }
    let peak_net_overhead_bytes = match (state.baseline_free_bytes, state.min_free_observed) {
        (Some(base), Some(min_f)) => Some(base.saturating_sub(min_f)),
        _ => None,
    };
    let mut archive_deleted = false;
    let mut diagnostic_hint = None;
    if params.delete_archive_after_verify {
        if state.skipped_files > 0 || state.filtered_out_entries > 0 {
            diagnostic_hint = Some(format!(
                "Archive was NOT deleted because {} entries were skipped ({} filtered out).",
                state.skipped_files, state.filtered_out_entries
            ));
        } else {
            let failures = tracker.verify_extracted_output();
            if !failures.is_empty() {
                return Err(ExtractionError::Archive(format!(
                    "Post-extraction verification failed ({} failure(s)); source archive was NOT deleted.",
                    failures.len()
                )));
            }
            if params.archive_path.exists() {
                std::fs::remove_file(params.archive_path).map_err(|e| ExtractionError::Io {
                    entry: params.archive_path.to_string_lossy().to_string(),
                    source: e,
                })?;
                archive_deleted = true;
            }
        }
    }

    let final_archive_physical_bytes = if archive_deleted {
        Some(0)
    } else {
        get_physical_allocated_bytes(params.archive_path).ok()
    };

    Ok(ExtractionSummary {
        job_id: tracker.manifest.job_id.clone(),
        archive_path: params.archive_path.to_path_buf(),
        destination: params.destination.to_path_buf(),
        manifest_path: params.manifest_path.to_path_buf(),
        total_entries: params.entries.len(),
        extracted_files: state.extracted_files,
        skipped_files: state.skipped_files,
        created_directories: state.created_directories,
        total_uncompressed_bytes: state.total_uncompressed_bytes,
        sparse_bytes_saved: state.sparse_bytes_saved,
        reclaimed_archive_bytes: 0,
        peak_disk_footprint_bytes: state.peak_disk_footprint,
        throughput_mb_per_sec,
        duration,
        baseline_free_bytes: state.baseline_free_bytes,
        min_free_bytes_observed: state.min_free_observed,
        final_free_bytes,
        peak_net_overhead_bytes,
        final_archive_physical_bytes,
        elapsed_secs: secs,
        archive_deleted,
        diagnostic_hint,
        dry_run: false,
        filtered_out_entries: state.filtered_out_entries,
    })
}

#[cfg(feature = "tar")]
fn process_tar_entries<F: FnMut(ExtractionProgress)>(
    format: ArchiveFormat,
    tracker: &mut StateTracker,
    params: StreamPassParams<'_>,
    mut on_progress: F,
) -> Result<ExtractionSummary, ExtractionError> {
    let mut state = StreamPassState::new(&params);
    let mut active: Option<ActiveStreamEntry> = None;
    let mut fatal_error: Option<(Option<usize>, ExtractionError)> = None;

    let pass_res =
        TarExtractor::extract_pass_with_format(params.archive_path, format, |idx, name| {
            match decide_stream_entry(
                idx,
                name,
                &mut active,
                &mut fatal_error,
                &params,
                &mut state,
                tracker,
                &mut on_progress,
            ) {
                StreamDecision::Extract(w) => Ok(TarEntryDecision::Extract(w)),
                StreamDecision::Skip => Ok(TarEntryDecision::Skip),
                StreamDecision::Stop => Ok(TarEntryDecision::Stop),
            }
        });

    let mapped = pass_res.map(|o| matches!(o, TarPassOutcome::Complete));
    finish_stream_pass(
        mapped,
        "TAR",
        active,
        fatal_error,
        &params,
        state,
        tracker,
        &mut on_progress,
    )
}

#[cfg(feature = "sevenz")]
fn process_sevenz_entries<F: FnMut(ExtractionProgress)>(
    session: SevenZSession,
    tracker: &mut StateTracker,
    params: StreamPassParams<'_>,
    mut on_progress: F,
) -> Result<ExtractionSummary, ExtractionError> {
    let mut state = StreamPassState::new(&params);
    let mut active: Option<ActiveStreamEntry> = None;
    let mut fatal_error: Option<(Option<usize>, ExtractionError)> = None;

    let pass_res = session.extract_pass(|idx, name| {
        match decide_stream_entry(
            idx,
            name,
            &mut active,
            &mut fatal_error,
            &params,
            &mut state,
            tracker,
            &mut on_progress,
        ) {
            StreamDecision::Extract(w) => Ok(SevenZEntryDecision::Extract(w)),
            StreamDecision::Skip => Ok(SevenZEntryDecision::Skip),
            StreamDecision::Stop => Ok(SevenZEntryDecision::Stop),
        }
    });

    let mapped = pass_res.map(|o| matches!(o, SevenZPassOutcome::Complete));
    finish_stream_pass(
        mapped,
        "7-Zip",
        active,
        fatal_error,
        &params,
        state,
        tracker,
        &mut on_progress,
    )
}

#[cfg(feature = "rar")]
struct RarProcessParams<'a> {
    archive_path: &'a Path,
    volumes: &'a [PathBuf],
    destination: &'a Path,
    manifest_path: &'a Path,
    entries: &'a [crate::archive::ArchiveEntryMetadata],
    total_uncompressed_archive_size: u64,
    total_compressed_archive_size: u64,
    collision_policy: CollisionPolicy,
    enable_sparse: bool,
    max_compression_ratio: f64,
    max_file_size: Option<u64>,
    max_total_size: Option<u64>,
    verbose: bool,
    quiet: bool,
    start_time: Instant,
    initial_archive_phys: u64,
    already_extracted_bytes: u64,
    already_reclaimed_bytes: u64,
    delete_archive_after_verify: bool,
    min_free_bytes: Option<u64>,
    max_disk_overhead: Option<u64>,
    initial_dest_free_bytes: Option<u64>,
    initial_archive_free_bytes: Option<u64>,
    archive_file_size: u64,
    central_directory_offset: u64,
    central_directory_size: u64,
    initial_reclaimed_ranges: Vec<(u64, u64)>,
    cancel_token: Option<Arc<AtomicBool>>,
    pause_token: Option<Arc<AtomicBool>>,
    has_password: bool,
    matcher: &'a SelectionMatcher,
    stream_reclaim: bool,
    stream_reclaim_interval_bytes: u64,
    stream_reclaim_supported: bool,
}

#[cfg(feature = "rar")]
enum ActiveRarEntry {
    File {
        idx: usize,
        handle: SafeEntrySinkHandle,
    },
    Symlink {
        idx: usize,
        target_path: PathBuf,
        handle: BoundedSymlinkHandle,
    },
}

#[cfg(feature = "rar")]
impl ActiveRarEntry {
    fn idx(&self) -> usize {
        match self {
            ActiveRarEntry::File { idx, .. } | ActiveRarEntry::Symlink { idx, .. } => *idx,
        }
    }

    fn cleanup_on_error(self) -> Option<ExtractionError> {
        match self {
            ActiveRarEntry::File { handle, .. } => handle.cleanup_on_error(),
            ActiveRarEntry::Symlink { .. } => None,
        }
    }
}

#[cfg(feature = "rar")]
struct RarRunState {
    current_extracted_bytes: u64,
    current_reclaimed_bytes: u64,
    peak_disk_footprint: u64,
    baseline_free_bytes: Option<u64>,
    min_free_observed: Option<u64>,
    extracted_files: usize,
    skipped_files: usize,
    filtered_out_entries: usize,
    created_directories: usize,
    crc_failures: usize,
    total_uncompressed_bytes: u64,
    sparse_bytes_saved: u64,
    warned_reclamation_unsupported: bool,
    all_reclaimed_ranges: Vec<(u64, u64)>,
}

#[cfg(feature = "rar")]
impl RarRunState {
    fn record_free(&mut self, avail: u64) {
        match self.min_free_observed {
            Some(prev) if avail < prev => self.min_free_observed = Some(avail),
            None => self.min_free_observed = Some(avail),
            _ => {}
        }
    }

    fn emit_progress<F: FnMut(ExtractionProgress)>(
        &mut self,
        params: &RarProcessParams<'_>,
        idx: usize,
        current_entry_bytes: u64,
        is_paused: bool,
        active_range: Option<(u64, u64)>,
        on_progress: &mut F,
    ) {
        let entry = &params.entries[idx];
        let elapsed_secs = params.start_time.elapsed().as_secs_f64();
        let newly = self
            .current_extracted_bytes
            .saturating_sub(params.already_extracted_bytes);
        let live_mb_s = if elapsed_secs > 0.0 {
            (newly as f64 / 1_048_576.0) / elapsed_secs
        } else {
            0.0
        };
        let free_now = get_free_disk_bytes(params.destination).ok();
        if let Some(avail) = free_now {
            self.record_free(avail);
        }
        let net_overhead = match (self.baseline_free_bytes, free_now) {
            (Some(base), Some(avail)) => Some(base.saturating_sub(avail)),
            _ => None,
        };
        on_progress(ExtractionProgress {
            current_entry_index: idx + 1,
            total_entries: params.entries.len(),
            current_entry_name: entry.name.clone(),
            bytes_extracted: self.current_extracted_bytes,
            total_uncompressed_bytes: params.total_uncompressed_archive_size,
            sparse_bytes_saved: self.sparse_bytes_saved,
            reclaimed_archive_bytes: params.already_reclaimed_bytes + self.current_reclaimed_bytes,
            peak_disk_footprint_bytes: self.peak_disk_footprint,
            throughput_mb_per_sec: live_mb_s,
            total_compressed_bytes: params.total_compressed_archive_size,
            archive_physical_bytes: params
                .initial_archive_phys
                .saturating_sub(self.current_reclaimed_bytes),
            current_entry_bytes,
            current_entry_total_bytes: entry.uncompressed_size,
            free_bytes: free_now,
            net_overhead_bytes: net_overhead,
            min_free_bytes: params.min_free_bytes,
            max_disk_overhead: params.max_disk_overhead,
            elapsed_secs,
            archive_file_size: params.archive_file_size,
            central_directory_offset: params.central_directory_offset,
            central_directory_size: params.central_directory_size,
            active_read_range: active_range,
            reclaimed_ranges: self.all_reclaimed_ranges.clone(),
            crc_failures: self.crc_failures,
            is_paused,
        });
    }
}

#[cfg(feature = "rar")]
fn finalize_active_rar_entry<F: FnMut(ExtractionProgress)>(
    active_entry: ActiveRarEntry,
    params: &RarProcessParams<'_>,
    state: &mut RarRunState,
    tracker: &mut StateTracker,
    puncher: &mut Option<ArchiveHolePuncher>,
    on_progress: &mut F,
) -> Result<(), ExtractionError> {
    let idx = active_entry.idx();
    let entry = &params.entries[idx];
    let total_entries = params.entries.len();

    match active_entry {
        ActiveRarEntry::File { handle, .. } => {
            let finalized = handle.finalize()?;

            // Store BLAKE3 before persisting Verified state.
            tracker.set_entry_blake3(&entry.name, &finalized.blake3_hex);
            tracker.set_entry_extracted(&entry.name);

            let can_punch = puncher.is_some() && entry.reclaimable;
            if can_punch {
                // Persist Verified transition BEFORE punching any bytes from the archive.
                tracker
                    .set_entry_verified(&entry.name, finalized.path.clone())
                    .map_err(|e| ExtractionError::Archive(e.to_string()))?;
            } else {
                tracker
                    .set_entry_verified_and_reclaimed(&entry.name, finalized.path.clone(), false)
                    .map_err(|e| ExtractionError::Archive(e.to_string()))?;
            }

            let mut punched_bytes = 0u64;
            if can_punch {
                if let Some(p) = puncher.as_mut() {
                    match p.punch_rar_entry(entry) {
                        Ok(punched) if punched > 0 => {
                            punched_bytes = punched;
                            if let Some((rs, len)) =
                                crate::reclamation::puncher::compute_inward_reclaim_range(
                                    entry.data_offset,
                                    entry.compressed_size,
                                    p.block_size(),
                                )
                            {
                                let r_end = rs.saturating_add(len);
                                tracker.set_entry_last_punched_offset(&entry.name, r_end);
                                merge_byte_range(&mut state.all_reclaimed_ranges, rs, r_end);
                            }
                            tracker
                                .set_entry_reclaimed(&entry.name)
                                .map_err(|e| ExtractionError::Archive(e.to_string()))?;
                        }
                        Ok(_) => {}
                        Err(crate::reclamation::ReclamationError::UnsupportedFilesystem) => {
                            if !state.warned_reclamation_unsupported {
                                state.warned_reclamation_unsupported = true;
                                if !params.quiet {
                                    eprintln!("Warning: filesystem does not support sparse hole punching. Archive reclamation is disabled.");
                                }
                            }
                            *puncher = None;
                        }
                        Err(e) => {
                            if params.verbose {
                                eprintln!(
                                    "Warning: storage reclamation skipped for '{}': {}",
                                    entry.name, e
                                );
                            }
                        }
                    }
                }
            }

            state.extracted_files += 1;
            state.total_uncompressed_bytes += finalized.uncompressed_bytes;
            state.sparse_bytes_saved += finalized.sparse_bytes_saved;

            // Footprint right before tail punch (matches ZIP peak footprint accounting).
            let footprint_pre_punch = params
                .initial_archive_phys
                .saturating_sub(state.current_reclaimed_bytes)
                .saturating_add(
                    (state.current_extracted_bytes + finalized.uncompressed_bytes)
                        .saturating_sub(state.sparse_bytes_saved),
                );
            if footprint_pre_punch > state.peak_disk_footprint {
                state.peak_disk_footprint = footprint_pre_punch;
            }

            state.current_extracted_bytes += finalized.uncompressed_bytes;
            state.current_reclaimed_bytes += punched_bytes;
        }
        ActiveRarEntry::Symlink {
            target_path,
            handle,
            ..
        } => {
            let target_bytes = handle.into_bytes()?;
            let created =
                create_safe_symlink(params.destination, entry, target_path, &target_bytes)?;
            let target_str = std::str::from_utf8(&target_bytes).map_err(|_| {
                ExtractionError::Archive(format!(
                    "Symlink target for entry '{}' is not valid UTF-8",
                    entry.name
                ))
            })?;
            tracker.set_entry_symlink_target(&entry.name, target_str);
            tracker.set_entry_extracted(&entry.name);
            tracker
                .set_entry_verified_and_reclaimed(&entry.name, created, false)
                .map_err(|e| ExtractionError::Archive(e.to_string()))?;
            state.extracted_files += 1;
            state.total_uncompressed_bytes += entry.uncompressed_size;
            state.current_extracted_bytes += entry.uncompressed_size;
        }
    }

    let next_range = if idx + 1 < total_entries {
        let next_e = &params.entries[idx + 1];
        if next_e.compressed_size > 0 {
            Some((next_e.data_offset, next_e.data_end_offset()))
        } else {
            None
        }
    } else {
        None
    };
    state.emit_progress(
        params,
        idx,
        entry.uncompressed_size,
        false,
        next_range,
        on_progress,
    );
    Ok(())
}

#[cfg(feature = "rar")]
fn process_rar_entries<F: FnMut(ExtractionProgress)>(
    session: RarArchiveSession,
    mut puncher: Option<ArchiveHolePuncher>,
    tracker: &mut StateTracker,
    params: RarProcessParams<'_>,
    mut on_progress: F,
) -> Result<ExtractionSummary, ExtractionError> {
    let mut state = RarRunState {
        current_extracted_bytes: params.already_extracted_bytes,
        current_reclaimed_bytes: 0,
        peak_disk_footprint: params
            .initial_archive_phys
            .saturating_add(params.already_extracted_bytes),
        baseline_free_bytes: params.initial_dest_free_bytes,
        min_free_observed: params.initial_dest_free_bytes,
        extracted_files: 0,
        skipped_files: 0,
        filtered_out_entries: 0,
        created_directories: 0,
        crc_failures: 0,
        total_uncompressed_bytes: 0,
        sparse_bytes_saved: 0,
        warned_reclamation_unsupported: false,
        all_reclaimed_ranges: params.initial_reclaimed_ranges.clone(),
    };

    // RAR5 mid-entry `--stream-reclaim` path (non-solid, single-volume, unencrypted, non-split RAR5):
    // Iterates entry indices directly calling `RarArchiveSession::stream_entry_with_progress`,
    // punching inward strictly capped by `entry.reclaim_ceiling_offset`.
    if params.stream_reclaim && params.stream_reclaim_supported && puncher.is_some() {
        return process_rar5_stream_reclaim_entries(
            session,
            puncher,
            tracker,
            params,
            state,
            on_progress,
        );
    }

    let total_entries = params.entries.len();
    let mut active: Option<ActiveRarEntry> = None;
    let mut fatal_error: Option<(Option<usize>, ExtractionError)> = None;

    let pass_res = session.extract_pass(|idx, _name| {
        if let Some(prev) = active.take() {
            let prev_idx = prev.idx();
            if let Err(err) = finalize_active_rar_entry(
                prev,
                &params,
                &mut state,
                tracker,
                &mut puncher,
                &mut on_progress,
            ) {
                fatal_error = Some((Some(prev_idx), err));
                return Ok(RarEntryDecision::Stop);
            }
        }

        if let Some(ref cancel) = params.cancel_token {
            if cancel.load(Ordering::Relaxed) {
                fatal_error = Some((
                    None,
                    ExtractionError::Archive("Extraction cancelled by user".to_string()),
                ));
                return Ok(RarEntryDecision::Stop);
            }
        }

        let Some(entry) = params.entries.get(idx) else {
            fatal_error = Some((
                None,
                ExtractionError::Archive(format!(
                    "RAR archive entry index {} out of bounds (expected {})",
                    idx, total_entries
                )),
            ));
            return Ok(RarEntryDecision::Stop);
        };

        if let Some(ref pause) = params.pause_token {
            if pause.load(Ordering::Relaxed) {
                let _ = tracker.flush();
                let active_range = if entry.compressed_size > 0 {
                    Some((entry.data_offset, entry.data_end_offset()))
                } else {
                    None
                };
                state.emit_progress(&params, idx, 0, true, active_range, &mut on_progress);
                while pause.load(Ordering::Relaxed) {
                    if let Some(ref cancel) = params.cancel_token {
                        if cancel.load(Ordering::Relaxed) {
                            fatal_error = Some((
                                None,
                                ExtractionError::Archive(
                                    "Extraction cancelled by user".to_string(),
                                ),
                            ));
                            return Ok(RarEntryDecision::Stop);
                        }
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        }

        if !params.matcher.matches(&entry.name) {
            state.filtered_out_entries += 1;
            state.skipped_files += 1;
            return Ok(RarEntryDecision::Skip);
        }

        if params.collision_policy != CollisionPolicy::Overwrite
            && params.collision_policy != CollisionPolicy::Rename
        {
            if let Some(record) = tracker.manifest.entries.get(&entry.name) {
                if matches!(record.state, EntryState::Verified | EntryState::Reclaimed) {
                    if params.verbose && !params.quiet {
                        println!(
                            "[{}/{}] (Verified) Skipping: {}",
                            idx + 1,
                            total_entries,
                            entry.name
                        );
                    }
                    if !entry.is_dir {
                        state.extracted_files += 1;
                        state.total_uncompressed_bytes += entry.uncompressed_size;
                    } else {
                        state.created_directories += 1;
                    }
                    return Ok(RarEntryDecision::Skip);
                } else if matches!(record.state, EntryState::Skipped) {
                    state.skipped_files += 1;
                    return Ok(RarEntryDecision::Skip);
                }
            }
        }

        if params.verbose && !params.quiet {
            println!("[{}/{}] Extracting: {}", idx + 1, total_entries, entry.name);
        }

        if let Err(err) = check_disk_space_guardrails(
            params.destination,
            Some(params.archive_path),
            params.min_free_bytes,
            params.max_disk_overhead,
            params.initial_dest_free_bytes,
            params.initial_archive_free_bytes,
        ) {
            fatal_error = Some((Some(idx), err));
            return Ok(RarEntryDecision::Stop);
        }

        tracker.set_entry_extracting(&entry.name);

        let remaining_total_bytes = params
            .max_total_size
            .map(|max_t| max_t.saturating_sub(state.total_uncompressed_bytes));

        let limits = EntrySinkLimits {
            max_compression_ratio: params.max_compression_ratio,
            max_file_size: params.max_file_size,
            remaining_total_bytes,
            enable_sparse: params.enable_sparse,
            free_check_path: params.destination.to_path_buf(),
            archive_free_check_path: Some(params.archive_path.to_path_buf()),
            min_free_bytes: params.min_free_bytes,
            max_disk_overhead: params.max_disk_overhead,
            initial_free_bytes: params.initial_dest_free_bytes,
            initial_archive_free_bytes: params.initial_archive_free_bytes,
            cancel_token: params.cancel_token.clone(),
            pause_token: params.pause_token.clone(),
        };

        match prepare_safe_entry_with_options(
            entry,
            params.destination,
            params.collision_policy,
            limits,
            params.has_password,
        ) {
            Ok(PreparedEntry::Directory { path }) => {
                tracker.set_entry_extracted(&entry.name);
                if let Err(e) = tracker.set_entry_verified_and_reclaimed(&entry.name, path, false) {
                    fatal_error = Some((Some(idx), ExtractionError::Archive(e.to_string())));
                    return Ok(RarEntryDecision::Stop);
                }
                state.created_directories += 1;
                state.emit_progress(&params, idx, 0, false, None, &mut on_progress);
                Ok(RarEntryDecision::Skip)
            }
            Ok(PreparedEntry::Skipped { path }) => {
                if let Err(e) = tracker.set_entry_skipped(&entry.name, path) {
                    fatal_error = Some((Some(idx), ExtractionError::Archive(e.to_string())));
                    return Ok(RarEntryDecision::Stop);
                }
                state.skipped_files += 1;
                state.emit_progress(&params, idx, 0, false, None, &mut on_progress);
                Ok(RarEntryDecision::Skip)
            }
            Ok(PreparedEntry::Symlink { target_path }) => {
                if let Some(ref target_str) = entry.symlink_target {
                    // RAR5 redirection stores target directly in header metadata.
                    match create_safe_symlink(
                        params.destination,
                        entry,
                        target_path,
                        target_str.as_bytes(),
                    ) {
                        Ok(created) => {
                            tracker.set_entry_extracted(&entry.name);
                            if let Err(e) = tracker.set_entry_verified_and_reclaimed(
                                &entry.name,
                                created,
                                false,
                            ) {
                                fatal_error =
                                    Some((Some(idx), ExtractionError::Archive(e.to_string())));
                                return Ok(RarEntryDecision::Stop);
                            }
                            state.extracted_files += 1;
                            state.total_uncompressed_bytes += entry.uncompressed_size;
                            state.current_extracted_bytes += entry.uncompressed_size;
                            state.emit_progress(
                                &params,
                                idx,
                                entry.uncompressed_size,
                                false,
                                None,
                                &mut on_progress,
                            );
                            Ok(RarEntryDecision::Skip)
                        }
                        Err(err) => {
                            fatal_error = Some((Some(idx), err));
                            Ok(RarEntryDecision::Stop)
                        }
                    }
                } else {
                    // RAR4 symlink stores target bytes in entry payload.
                    let (writer, handle) = BoundedSymlinkWriter::new(4096);
                    active = Some(ActiveRarEntry::Symlink {
                        idx,
                        target_path,
                        handle,
                    });
                    Ok(RarEntryDecision::Extract(Box::new(writer)))
                }
            }
            Ok(PreparedEntry::File { sink, handle }) => {
                active = Some(ActiveRarEntry::File { idx, handle });
                Ok(RarEntryDecision::Extract(Box::new(sink)))
            }
            Err(err) => {
                fatal_error = Some((Some(idx), err));
                Ok(RarEntryDecision::Stop)
            }
        }
    });

    // If our callback stopped the pass with a specific error, clean up any temp file and return it.
    if let Some((failed_idx_opt, err)) = fatal_error.take() {
        if let Some(leftover) = active.take() {
            let _ = leftover.cleanup_on_error();
        }
        if matches!(err, ExtractionError::CrcMismatch { .. }) {
            state.crc_failures += 1;
        }
        if let Some(failed_idx) = failed_idx_opt {
            if let Some(entry) = params.entries.get(failed_idx) {
                if let Err(persist_err) = tracker.set_entry_failed(&entry.name, err.to_string()) {
                    eprintln!(
                        "Warning: failed to persist FAILED state for '{}': {}",
                        entry.name, persist_err
                    );
                }
                if state.crc_failures > 0 {
                    state.emit_progress(&params, failed_idx, 0, false, None, &mut on_progress);
                }
            }
        }
        let _ = tracker.flush();
        return Err(err);
    }

    match pass_res {
        Ok(RarPassOutcome::Complete) => {
            if let Some(last) = active.take() {
                let last_idx = last.idx();
                if let Err(err) = finalize_active_rar_entry(
                    last,
                    &params,
                    &mut state,
                    tracker,
                    &mut puncher,
                    &mut on_progress,
                ) {
                    if matches!(err, ExtractionError::CrcMismatch { .. }) {
                        state.crc_failures += 1;
                    }
                    if let Some(entry) = params.entries.get(last_idx) {
                        if let Err(persist_err) =
                            tracker.set_entry_failed(&entry.name, err.to_string())
                        {
                            eprintln!(
                                "Warning: failed to persist FAILED state for '{}': {}",
                                entry.name, persist_err
                            );
                        }
                        if state.crc_failures > 0 {
                            state.emit_progress(
                                &params,
                                last_idx,
                                0,
                                false,
                                None,
                                &mut on_progress,
                            );
                        }
                    }
                    let _ = tracker.flush();
                    return Err(err);
                }
            }
        }
        Ok(RarPassOutcome::Stopped) => {
            if let Some(leftover) = active.take() {
                let _ = leftover.cleanup_on_error();
            }
            let _ = tracker.flush();
            return Err(ExtractionError::Archive(
                "RAR extraction stopped before completion".to_string(),
            ));
        }
        Err(rars_err) => {
            let mut failed_idx_opt = None;
            let mut sink_err = None;
            if let Some(leftover) = active.take() {
                failed_idx_opt = Some(leftover.idx());
                sink_err = leftover.cleanup_on_error();
            }
            let err = sink_err.unwrap_or_else(|| {
                ExtractionError::Archive(format!("RAR extraction failed: {}", rars_err))
            });
            if matches!(err, ExtractionError::CrcMismatch { .. })
                || err.to_string().to_ascii_lowercase().contains("crc")
            {
                state.crc_failures += 1;
            }
            if let Some(failed_idx) = failed_idx_opt {
                if let Some(entry) = params.entries.get(failed_idx) {
                    if let Err(persist_err) = tracker.set_entry_failed(&entry.name, err.to_string())
                    {
                        eprintln!(
                            "Warning: failed to persist FAILED state for '{}': {}",
                            entry.name, persist_err
                        );
                    }
                    if state.crc_failures > 0 {
                        state.emit_progress(&params, failed_idx, 0, false, None, &mut on_progress);
                    }
                }
            }
            let _ = tracker.flush();
            return Err(err);
        }
    }

    tracker
        .flush()
        .map_err(|e| ExtractionError::Archive(e.to_string()))?;

    let duration = params.start_time.elapsed();
    let secs = duration.as_secs_f64();
    let newly_extracted = state
        .current_extracted_bytes
        .saturating_sub(params.already_extracted_bytes);
    let throughput_mb_per_sec = if secs > 0.0 {
        (newly_extracted as f64 / 1_048_576.0) / secs
    } else {
        0.0
    };
    let reclaimed_archive_bytes = params.already_reclaimed_bytes
        + puncher
            .as_ref()
            .map(|p| p.total_reclaimed_bytes())
            .unwrap_or(0);
    let final_free_bytes = get_free_disk_bytes(params.destination).ok();
    if let Some(f) = final_free_bytes {
        state.record_free(f);
    }
    let peak_net_overhead_bytes = match (state.baseline_free_bytes, state.min_free_observed) {
        (Some(base), Some(min_f)) => Some(base.saturating_sub(min_f)),
        _ => None,
    };
    let mut archive_deleted = false;
    let mut diagnostic_hint = if secs >= 30.0 && throughput_mb_per_sec < 80.0 {
        Some(format!(
            "Average throughput was {:.1} MB/s over {:.0}s (likely I/O-bound).",
            throughput_mb_per_sec, secs
        ))
    } else {
        None
    };

    if params.delete_archive_after_verify {
        if state.skipped_files > 0 || state.filtered_out_entries > 0 {
            let msg = format!(
                "Archive was NOT deleted because {} entries were skipped ({} filtered out).",
                state.skipped_files, state.filtered_out_entries
            );
            diagnostic_hint = Some(match diagnostic_hint {
                Some(prev) => format!("{} {}", prev, msg),
                None => msg,
            });
        } else {
            let failures = tracker.verify_extracted_output();
            if !failures.is_empty() {
                return Err(ExtractionError::Archive(format!(
                    "Post-extraction verification failed ({} failure(s)); source archive was NOT deleted.",
                    failures.len()
                )));
            }
            drop(puncher);
            drop(session);
            let volumes_to_delete: Vec<PathBuf> = if params.volumes.is_empty() {
                vec![params.archive_path.to_path_buf()]
            } else {
                params.volumes.to_vec()
            };
            for vol in &volumes_to_delete {
                if vol.exists() {
                    std::fs::remove_file(vol).map_err(|e| ExtractionError::Io {
                        entry: vol.to_string_lossy().to_string(),
                        source: e,
                    })?;
                }
            }
            archive_deleted = true;
        }
    }

    let final_archive_physical_bytes = if archive_deleted {
        Some(0)
    } else if !params.volumes.is_empty() {
        let mut total_phys = 0u64;
        let mut any_ok = false;
        for vol in params.volumes {
            if let Ok(b) = get_physical_allocated_bytes(vol) {
                total_phys = total_phys.saturating_add(b);
                any_ok = true;
            }
        }
        any_ok.then_some(total_phys)
    } else {
        get_physical_allocated_bytes(params.archive_path).ok()
    };

    Ok(ExtractionSummary {
        job_id: tracker.manifest.job_id.clone(),
        archive_path: params.archive_path.to_path_buf(),
        destination: params.destination.to_path_buf(),
        manifest_path: params.manifest_path.to_path_buf(),
        total_entries,
        extracted_files: state.extracted_files,
        skipped_files: state.skipped_files,
        created_directories: state.created_directories,
        total_uncompressed_bytes: state.total_uncompressed_bytes,
        sparse_bytes_saved: state.sparse_bytes_saved,
        reclaimed_archive_bytes,
        peak_disk_footprint_bytes: state.peak_disk_footprint,
        throughput_mb_per_sec,
        duration,
        baseline_free_bytes: state.baseline_free_bytes,
        min_free_bytes_observed: state.min_free_observed,
        final_free_bytes,
        peak_net_overhead_bytes,
        final_archive_physical_bytes,
        elapsed_secs: secs,
        archive_deleted,
        diagnostic_hint,
        dry_run: false,
        filtered_out_entries: state.filtered_out_entries,
    })
}

#[cfg(feature = "rar")]
fn process_rar5_stream_reclaim_entries<F: FnMut(ExtractionProgress)>(
    session: RarArchiveSession,
    mut puncher: Option<ArchiveHolePuncher>,
    tracker: &mut StateTracker,
    params: RarProcessParams<'_>,
    mut state: RarRunState,
    mut on_progress: F,
) -> Result<ExtractionSummary, ExtractionError> {
    let total_entries = params.entries.len();
    let interval = params.stream_reclaim_interval_bytes.max(65_536);
    let safety_margin = if params.stream_reclaim_interval_bytes < DEFAULT_STREAM_SAFETY_MARGIN_BYTES
    {
        params.stream_reclaim_interval_bytes / 4
    } else {
        DEFAULT_STREAM_SAFETY_MARGIN_BYTES
    };

    for idx in 0..total_entries {
        if let Some(ref cancel) = params.cancel_token {
            if cancel.load(Ordering::Relaxed) {
                let _ = tracker.flush();
                return Err(ExtractionError::Archive(
                    "Extraction cancelled by user".to_string(),
                ));
            }
        }

        let entry = &params.entries[idx];
        if let Some(ref pause) = params.pause_token {
            if pause.load(Ordering::Relaxed) {
                let _ = tracker.flush();
                let active_range = if entry.compressed_size > 0 {
                    Some((entry.data_offset, entry.data_end_offset()))
                } else {
                    None
                };
                state.emit_progress(&params, idx, 0, true, active_range, &mut on_progress);
                while pause.load(Ordering::Relaxed) {
                    if let Some(ref cancel) = params.cancel_token {
                        if cancel.load(Ordering::Relaxed) {
                            let _ = tracker.flush();
                            return Err(ExtractionError::Archive(
                                "Extraction cancelled by user".to_string(),
                            ));
                        }
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        }

        if !params.matcher.matches(&entry.name) {
            state.filtered_out_entries += 1;
            state.skipped_files += 1;
            continue;
        }

        if params.collision_policy != CollisionPolicy::Overwrite
            && params.collision_policy != CollisionPolicy::Rename
        {
            if let Some(record) = tracker.manifest.entries.get(&entry.name) {
                if matches!(record.state, EntryState::Verified | EntryState::Reclaimed) {
                    if !entry.is_dir {
                        state.extracted_files += 1;
                        state.total_uncompressed_bytes += entry.uncompressed_size;
                    } else {
                        state.created_directories += 1;
                    }
                    continue;
                } else if matches!(record.state, EntryState::Skipped) {
                    state.skipped_files += 1;
                    continue;
                }
            }
        }

        check_disk_space_guardrails(
            params.destination,
            Some(params.archive_path),
            params.min_free_bytes,
            params.max_disk_overhead,
            params.initial_dest_free_bytes,
            params.initial_archive_free_bytes,
        )?;

        tracker.set_entry_extracting(&entry.name);
        if entry.compressed_size >= interval {
            tracker.manifest_needs_save = true;
            let _ = tracker.flush();
        }

        let remaining_total_bytes = params
            .max_total_size
            .map(|max_t| max_t.saturating_sub(state.total_uncompressed_bytes));
        let make_limits = || EntrySinkLimits {
            max_compression_ratio: params.max_compression_ratio,
            max_file_size: params.max_file_size,
            remaining_total_bytes,
            enable_sparse: params.enable_sparse,
            free_check_path: params.destination.to_path_buf(),
            archive_free_check_path: Some(params.archive_path.to_path_buf()),
            min_free_bytes: params.min_free_bytes,
            max_disk_overhead: params.max_disk_overhead,
            initial_free_bytes: params.initial_dest_free_bytes,
            initial_archive_free_bytes: params.initial_archive_free_bytes,
            cancel_token: params.cancel_token.clone(),
            pause_token: params.pause_token.clone(),
        };

        let prep = match prepare_safe_entry_with_options(
            entry,
            params.destination,
            params.collision_policy,
            make_limits(),
            params.has_password,
        ) {
            Ok(p) => p,
            Err(err) => {
                let _ = tracker.set_entry_failed(&entry.name, err.to_string());
                let _ = tracker.flush();
                return Err(err);
            }
        };

        match prep {
            PreparedEntry::Directory { path } => {
                tracker.set_entry_extracted(&entry.name);
                tracker
                    .set_entry_verified_and_reclaimed(&entry.name, path, false)
                    .map_err(|e| ExtractionError::Archive(e.to_string()))?;
                state.created_directories += 1;
                state.emit_progress(&params, idx, 0, false, None, &mut on_progress);
            }
            PreparedEntry::Skipped { path } => {
                tracker
                    .set_entry_skipped(&entry.name, path)
                    .map_err(|e| ExtractionError::Archive(e.to_string()))?;
                state.skipped_files += 1;
                state.emit_progress(&params, idx, 0, false, None, &mut on_progress);
            }
            PreparedEntry::Symlink { target_path } => {
                let target_bytes = match &entry.symlink_target {
                    Some(s) => s.as_bytes().to_vec(),
                    None => session
                        .read_entry_bytes_bounded(idx, 4096)
                        .map_err(|e| ExtractionError::Archive(e.to_string()))?,
                };
                let created =
                    create_safe_symlink(params.destination, entry, target_path, &target_bytes)?;
                let target_str = std::str::from_utf8(&target_bytes).map_err(|_| {
                    ExtractionError::Archive(format!(
                        "Symlink target for entry '{}' is not valid UTF-8",
                        entry.name
                    ))
                })?;
                tracker.set_entry_symlink_target(&entry.name, target_str);
                tracker.set_entry_extracted(&entry.name);
                tracker
                    .set_entry_verified_and_reclaimed(&entry.name, created, false)
                    .map_err(|e| ExtractionError::Archive(e.to_string()))?;
                state.extracted_files += 1;
                state.total_uncompressed_bytes += entry.uncompressed_size;
                state.current_extracted_bytes += entry.uncompressed_size;
                state.emit_progress(
                    &params,
                    idx,
                    entry.uncompressed_size,
                    false,
                    None,
                    &mut on_progress,
                );
            }
            PreparedEntry::File { mut sink, handle } => {
                let entry_end = entry.data_end_offset();
                let ceiling = entry
                    .reclaim_ceiling_offset
                    .unwrap_or(entry_end)
                    .min(entry_end);
                let mut next_punch_cursor = entry.data_offset;
                let mut punched_this_entry = 0u64;
                let mut last_check_offset = entry.data_offset;
                let mut fallback_reason: Option<String> = None;

                let stream_res = session.stream_entry_with_progress(
                    idx,
                    &mut sink,
                    |confirmed_consumed_offset, bytes_written| {
                        if let Some(ref cancel) = params.cancel_token {
                            if cancel.load(Ordering::Relaxed) {
                                anyhow::bail!("Extraction cancelled by user");
                            }
                        }
                        if let Some(ref pause) = params.pause_token {
                            if pause.load(Ordering::Relaxed) {
                                let _ = tracker.flush();
                                state.emit_progress(
                                    &params,
                                    idx,
                                    bytes_written,
                                    true,
                                    Some((confirmed_consumed_offset, entry_end)),
                                    &mut on_progress,
                                );
                                while pause.load(Ordering::Relaxed) {
                                    if let Some(ref cancel) = params.cancel_token {
                                        if cancel.load(Ordering::Relaxed) {
                                            anyhow::bail!("Extraction cancelled by user");
                                        }
                                    }
                                    std::thread::sleep(Duration::from_millis(50));
                                }
                            }
                        }

                        let delta = confirmed_consumed_offset.saturating_sub(last_check_offset);
                        if delta < interval {
                            return Ok(());
                        }
                        last_check_offset = confirmed_consumed_offset;

                        if entry.reclaimable {
                            let safe_end = confirmed_consumed_offset
                                .saturating_sub(safety_margin)
                                .min(ceiling);
                            if safe_end > next_punch_cursor {
                                if let Some(ref mut p) = puncher {
                                    match p.punch_range_bounded(
                                        next_punch_cursor,
                                        safe_end,
                                        entry.data_offset,
                                        ceiling,
                                    ) {
                                        Ok((punched, new_cursor)) if punched > 0 => {
                                            let old_start = new_cursor.saturating_sub(punched);
                                            next_punch_cursor = new_cursor;
                                            punched_this_entry =
                                                punched_this_entry.saturating_add(punched);
                                            state.current_reclaimed_bytes = state
                                                .current_reclaimed_bytes
                                                .saturating_add(punched);
                                            tracker.set_entry_last_punched_offset(
                                                &entry.name,
                                                new_cursor,
                                            );
                                            merge_byte_range(
                                                &mut state.all_reclaimed_ranges,
                                                old_start,
                                                new_cursor,
                                            );
                                        }
                                        Ok(_) => {}
                                        Err(
                                            crate::reclamation::ReclamationError::UnsupportedFilesystem,
                                        ) => {
                                            if !state.warned_reclamation_unsupported {
                                                state.warned_reclamation_unsupported = true;
                                                if !params.quiet {
                                                    eprintln!("Warning: filesystem does not support sparse hole punching. Archive reclamation is disabled.");
                                                }
                                            }
                                            puncher = None;
                                        }
                                        Err(e) => {
                                            anyhow::bail!(
                                                "Mid-entry RAR5 reclamation failed for '{}': {}",
                                                entry.name,
                                                e
                                            );
                                        }
                                    }
                                }
                            }
                        }

                        check_disk_space_guardrails(
                            params.destination,
                            Some(params.archive_path),
                            params.min_free_bytes,
                            params.max_disk_overhead,
                            params.initial_dest_free_bytes,
                            params.initial_archive_free_bytes,
                        )
                        .map_err(|e| anyhow::anyhow!("{}", e))?;

                        let live_fp = params
                            .initial_archive_phys
                            .saturating_sub(state.current_reclaimed_bytes)
                            .saturating_add(
                                state
                                    .current_extracted_bytes
                                    .saturating_add(bytes_written)
                                    .saturating_sub(state.sparse_bytes_saved),
                            );
                        if live_fp > state.peak_disk_footprint {
                            state.peak_disk_footprint = live_fp;
                        }
                        state.emit_progress(
                            &params,
                            idx,
                            bytes_written,
                            false,
                            Some((
                                confirmed_consumed_offset.min(entry_end),
                                entry_end,
                            )),
                            &mut on_progress,
                        );
                        Ok(())
                    },
                );

                drop(sink);

                let final_handle = match stream_res {
                    Ok(RarStreamOutcome::Completed { .. }) => handle,
                    Ok(RarStreamOutcome::Fallback(reason)) => {
                        if punched_this_entry > 0 {
                            let _ = handle.cleanup_on_error();
                            let msg = format!(
                                "RAR5 mid-entry stream fallback triggered after punching {} bytes for '{}' ({})",
                                punched_this_entry, entry.name, reason
                            );
                            tracker.set_entry_last_punched_offset(&entry.name, next_punch_cursor);
                            let _ = tracker.set_entry_failed(&entry.name, msg.clone());
                            let _ = tracker.flush();
                            return Err(ExtractionError::Archive(msg));
                        }
                        fallback_reason = Some(reason);
                        let _ = handle.cleanup_on_error();
                        let PreparedEntry::File {
                            sink: fb_sink,
                            handle: fb_handle,
                        } = prepare_safe_entry_with_options(
                            entry,
                            params.destination,
                            params.collision_policy,
                            make_limits(),
                            params.has_password,
                        )?
                        else {
                            return Err(ExtractionError::Archive(format!(
                                "Unexpected entry state preparing RAR5 fallback for '{}'",
                                entry.name
                            )));
                        };
                        if let Err(e) = session.extract_entry_to(idx, fb_sink) {
                            let sink_err = fb_handle.cleanup_on_error();
                            let err = sink_err.unwrap_or_else(|| {
                                ExtractionError::Archive(format!(
                                    "RAR5 fallback extraction failed for '{}': {}",
                                    entry.name, e
                                ))
                            });
                            let _ = tracker.set_entry_failed(&entry.name, err.to_string());
                            let _ = tracker.flush();
                            return Err(err);
                        }
                        fb_handle
                    }
                    Err(e) => {
                        let sink_err = handle.cleanup_on_error();
                        let base_err = sink_err.unwrap_or_else(|| {
                            ExtractionError::Archive(format!(
                                "RAR5 streaming extraction failed for '{}': {}",
                                entry.name, e
                            ))
                        });
                        let msg = if punched_this_entry > 0 {
                            tracker.set_entry_last_punched_offset(&entry.name, next_punch_cursor);
                            format!(
                                "Mid-entry reclamation aborted after punching {} bytes from source entry (last_punched_offset={}): {}",
                                punched_this_entry, next_punch_cursor, base_err
                            )
                        } else {
                            base_err.to_string()
                        };
                        if matches!(base_err, ExtractionError::CrcMismatch { .. })
                            || msg.to_ascii_lowercase().contains("crc")
                        {
                            state.crc_failures += 1;
                        }
                        let _ = tracker.set_entry_failed(&entry.name, msg);
                        let _ = tracker.flush();
                        return Err(base_err);
                    }
                };

                if let Some(ref reason) = fallback_reason {
                    if params.verbose && !params.quiet {
                        eprintln!(
                            "Info: RAR5 mid-entry stream-reclaim fell back for '{}': {}",
                            entry.name, reason
                        );
                    }
                }

                let finalized = match final_handle.finalize() {
                    Ok(f) => f,
                    Err(err) => {
                        if matches!(err, ExtractionError::CrcMismatch { .. }) {
                            state.crc_failures += 1;
                        }
                        let msg = if punched_this_entry > 0 {
                            tracker.set_entry_last_punched_offset(&entry.name, next_punch_cursor);
                            format!(
                                "Mid-entry reclamation aborted after punching {} bytes from source entry (last_punched_offset={}): {}",
                                punched_this_entry, next_punch_cursor, err
                            )
                        } else {
                            err.to_string()
                        };
                        let _ = tracker.set_entry_failed(&entry.name, msg);
                        let _ = tracker.flush();
                        return Err(err);
                    }
                };

                tracker.set_entry_blake3(&entry.name, &finalized.blake3_hex);
                tracker.set_entry_extracted(&entry.name);
                tracker
                    .set_entry_verified(&entry.name, finalized.path.clone())
                    .map_err(|e| ExtractionError::Archive(e.to_string()))?;

                let mut is_reclaimed = punched_this_entry > 0;
                if entry.reclaimable {
                    if let Some(ref mut p) = puncher {
                        let tail_start = if punched_this_entry > 0 {
                            next_punch_cursor
                        } else {
                            entry.data_offset
                        };
                        match p.punch_range_bounded(tail_start, ceiling, entry.data_offset, ceiling)
                        {
                            Ok((punched, new_cursor)) if punched > 0 => {
                                let old_start = new_cursor.saturating_sub(punched);
                                next_punch_cursor = new_cursor;
                                state.current_reclaimed_bytes =
                                    state.current_reclaimed_bytes.saturating_add(punched);
                                is_reclaimed = true;
                                merge_byte_range(
                                    &mut state.all_reclaimed_ranges,
                                    old_start,
                                    new_cursor,
                                );
                            }
                            Ok(_) => {}
                            Err(crate::reclamation::ReclamationError::UnsupportedFilesystem) => {
                                puncher = None;
                            }
                            Err(e) => {
                                if params.verbose {
                                    eprintln!(
                                        "Warning: RAR5 tail reclamation skipped for '{}': {}",
                                        entry.name, e
                                    );
                                }
                            }
                        }
                    }
                }

                if is_reclaimed {
                    tracker.set_entry_last_punched_offset(&entry.name, next_punch_cursor);
                    tracker
                        .set_entry_reclaimed(&entry.name)
                        .map_err(|e| ExtractionError::Archive(e.to_string()))?;
                }

                state.extracted_files += 1;
                state.total_uncompressed_bytes += finalized.uncompressed_bytes;
                state.sparse_bytes_saved += finalized.sparse_bytes_saved;
                let fp = params
                    .initial_archive_phys
                    .saturating_sub(state.current_reclaimed_bytes)
                    .saturating_add(
                        (state.current_extracted_bytes + finalized.uncompressed_bytes)
                            .saturating_sub(state.sparse_bytes_saved),
                    );
                if fp > state.peak_disk_footprint {
                    state.peak_disk_footprint = fp;
                }
                state.current_extracted_bytes += finalized.uncompressed_bytes;
                state.emit_progress(
                    &params,
                    idx,
                    finalized.uncompressed_bytes,
                    false,
                    if idx + 1 < total_entries {
                        let next_e = &params.entries[idx + 1];
                        if next_e.compressed_size > 0 {
                            Some((next_e.data_offset, next_e.data_end_offset()))
                        } else {
                            None
                        }
                    } else {
                        None
                    },
                    &mut on_progress,
                );
            }
        }
    }

    tracker
        .flush()
        .map_err(|e| ExtractionError::Archive(e.to_string()))?;

    let duration = params.start_time.elapsed();
    let secs = duration.as_secs_f64();
    let newly_extracted = state
        .current_extracted_bytes
        .saturating_sub(params.already_extracted_bytes);
    let throughput_mb_per_sec = if secs > 0.0 {
        (newly_extracted as f64 / 1_048_576.0) / secs
    } else {
        0.0
    };
    let reclaimed_archive_bytes = params.already_reclaimed_bytes
        + puncher
            .as_ref()
            .map(|p| p.total_reclaimed_bytes())
            .unwrap_or(0);
    let final_free_bytes = get_free_disk_bytes(params.destination).ok();
    if let Some(f) = final_free_bytes {
        state.record_free(f);
    }
    let peak_net_overhead_bytes = match (state.baseline_free_bytes, state.min_free_observed) {
        (Some(base), Some(min_f)) => Some(base.saturating_sub(min_f)),
        _ => None,
    };
    let mut archive_deleted = false;
    let mut diagnostic_hint = None;
    if params.delete_archive_after_verify {
        if state.skipped_files > 0 || state.filtered_out_entries > 0 {
            diagnostic_hint = Some(format!(
                "Archive was NOT deleted because {} entries were skipped ({} filtered out).",
                state.skipped_files, state.filtered_out_entries
            ));
        } else {
            let failures = tracker.verify_extracted_output();
            if !failures.is_empty() {
                return Err(ExtractionError::Archive(format!(
                    "Post-extraction verification failed ({} failure(s)); source archive was NOT deleted.",
                    failures.len()
                )));
            }
            drop(puncher);
            drop(session);
            let volumes_to_delete: Vec<PathBuf> = if params.volumes.is_empty() {
                vec![params.archive_path.to_path_buf()]
            } else {
                params.volumes.to_vec()
            };
            for vol in &volumes_to_delete {
                if vol.exists() {
                    std::fs::remove_file(vol).map_err(|e| ExtractionError::Io {
                        entry: vol.to_string_lossy().to_string(),
                        source: e,
                    })?;
                }
            }
            archive_deleted = true;
        }
    }

    let final_archive_physical_bytes = if archive_deleted {
        Some(0)
    } else {
        get_physical_allocated_bytes(params.archive_path).ok()
    };

    Ok(ExtractionSummary {
        job_id: tracker.manifest.job_id.clone(),
        archive_path: params.archive_path.to_path_buf(),
        destination: params.destination.to_path_buf(),
        manifest_path: params.manifest_path.to_path_buf(),
        total_entries,
        extracted_files: state.extracted_files,
        skipped_files: state.skipped_files,
        created_directories: state.created_directories,
        total_uncompressed_bytes: state.total_uncompressed_bytes,
        sparse_bytes_saved: state.sparse_bytes_saved,
        reclaimed_archive_bytes,
        peak_disk_footprint_bytes: state.peak_disk_footprint,
        throughput_mb_per_sec,
        duration,
        baseline_free_bytes: state.baseline_free_bytes,
        min_free_bytes_observed: state.min_free_observed,
        final_free_bytes,
        peak_net_overhead_bytes,
        final_archive_physical_bytes,
        elapsed_secs: secs,
        archive_deleted,
        diagnostic_hint,
        dry_run: false,
        filtered_out_entries: state.filtered_out_entries,
    })
}

impl ExtractionEngine {
    /// Extracts an archive to the destination directory with persistent manifest state tracking.
    pub fn extract(
        archive_path: &Path,
        options: &ExtractionOptions,
    ) -> Result<ExtractionSummary, ExtractionError> {
        Self::extract_with_progress(archive_path, options, |_| {})
    }

    /// Extracts an archive with a real-time per-entry progress callback.
    pub fn extract_with_progress<F: FnMut(ExtractionProgress)>(
        archive_path: &Path,
        options: &ExtractionOptions,
        on_progress: F,
    ) -> Result<ExtractionSummary, ExtractionError> {
        Self::extract_with_progress_and_cancel(archive_path, options, on_progress, None)
    }

    /// Extracts an archive with a real-time per-entry progress callback and an optional cancellation token.
    pub fn extract_with_progress_and_cancel<F: FnMut(ExtractionProgress)>(
        archive_path: &Path,
        options: &ExtractionOptions,
        on_progress: F,
        cancel_token: Option<Arc<AtomicBool>>,
    ) -> Result<ExtractionSummary, ExtractionError> {
        Self::extract_with_progress_and_control(
            archive_path,
            options,
            on_progress,
            cancel_token,
            None,
        )
    }

    /// Extracts an archive with real-time progress callback plus optional cancel and pause tokens.
    pub fn extract_with_progress_and_control<F: FnMut(ExtractionProgress)>(
        archive_path: &Path,
        options: &ExtractionOptions,
        on_progress: F,
        cancel_token: Option<Arc<AtomicBool>>,
        pause_token: Option<Arc<AtomicBool>>,
    ) -> Result<ExtractionSummary, ExtractionError> {
        let start_time = Instant::now();
        let _sleep_guard = SleepGuard::acquire(!options.allow_sleep);

        let password_bytes = options.password.as_deref().map(str::as_bytes);
        let matcher =
            SelectionMatcher::compile(&options.include_patterns, &options.exclude_patterns)?;

        // 1. Inspect archive headers and resolve data offsets (format-dispatched ZIP/RAR4/RAR5/TAR*/7z)
        let inspection = ArchiveInspector::inspect_with_password(archive_path, password_bytes)
            .map_err(map_inspect_error)?;

        let resolved_reclaim_mode = validate_extraction_preflight(
            archive_path,
            &inspection,
            options.reclaim_archive,
            options.stream_reclaim,
            options.stream_reclaim,
            options.reclaim_mode,
            !matcher.is_empty(),
            options.max_entries,
            options.max_total_size,
            password_bytes.is_some(),
            false,
        )?;
        let tail_truncate_mode = resolved_reclaim_mode == Some(ReclaimMode::TailTruncate);

        #[cfg(not(feature = "rar"))]
        if inspection.format.is_rar() {
            return Err(ExtractionError::RarFeatureDisabled);
        }
        #[cfg(not(feature = "tar"))]
        if inspection.format.is_tar() {
            return Err(ExtractionError::TarFeatureDisabled);
        }
        #[cfg(not(feature = "sevenz"))]
        if inspection.format.is_sevenz() {
            return Err(ExtractionError::SevenZFeatureDisabled);
        }

        // Dry-run: validate everything without creating dest dir, lock file, manifest, or modifying archive.
        if options.dry_run {
            let job_id = JobId::generate(archive_path, &inspection.identity);
            let manifest_path = match &options.state_dir {
                Some(dir) => dir.join(job_id.as_str()).join("manifest.json"),
                None => options.destination.join(".unpackr").join("manifest.json"),
            };
            return run_dry_run(
                archive_path,
                &options.destination,
                manifest_path,
                job_id.as_str().to_string(),
                &inspection,
                options.collision_policy,
                options.max_compression_ratio,
                options.max_file_size,
                &matcher,
                start_time,
            );
        }

        // 2. Open archive handle(s) and optional separate RW handle for in-place reclamation
        //    (independent handles ensure reader and puncher/truncator never share a file pointer).
        let (zip_archive_file, puncher, tail_truncator) = if inspection.format.is_tar()
            || inspection.format.is_sevenz()
        {
            (None, None, None)
        } else if inspection.format.is_rar() {
            let puncher = if options.reclaim_archive {
                check_reclaim_writable(archive_path).map_err(|e| {
                    ExtractionError::Archive(format!(
                        "Archive is not writable for in-place reclamation: {}",
                        e
                    ))
                })?;
                let puncher_file = std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(archive_path)
                    .map_err(|e| {
                        ExtractionError::Archive(format!(
                            "Failed to open archive for read/write reclamation: {}",
                            e
                        ))
                    })?;
                let punch_block_size = get_sparse_granularity(archive_path);
                Some(ArchiveHolePuncher::with_block_size(
                    puncher_file,
                    inspection.file_size,
                    inspection.central_directory_offset,
                    punch_block_size,
                ))
            } else {
                None
            };
            (None, puncher, None)
        } else if tail_truncate_mode {
            check_reclaim_writable(archive_path).map_err(|e| {
                ExtractionError::Archive(format!(
                    "Archive is not writable for tail-truncation reclamation: {}",
                    e
                ))
            })?;
            let file = open_sequential_read(archive_path).map_err(|e| {
                ExtractionError::Archive(format!(
                    "Failed to open archive for sequential extraction: {}",
                    e
                ))
            })?;
            let trunc_file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(archive_path)
                .map_err(|e| {
                    ExtractionError::Archive(format!(
                        "Failed to open archive for tail-truncation reclamation: {}",
                        e
                    ))
                })?;
            let truncator = ArchiveTailTruncator::new(trunc_file, 0).map_err(|e| {
                ExtractionError::Archive(format!(
                    "Failed to initialize archive tail truncator: {}",
                    e
                ))
            })?;
            (Some(file), None, Some(truncator))
        } else if options.reclaim_archive {
            check_reclaim_writable(archive_path).map_err(|e| {
                ExtractionError::Archive(format!(
                    "Archive is not writable for in-place reclamation: {}",
                    e
                ))
            })?;
            let file = open_sequential_read(archive_path).map_err(|e| {
                ExtractionError::Archive(format!(
                    "Failed to open archive for sequential extraction: {}",
                    e
                ))
            })?;
            let puncher_file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(archive_path)
                .map_err(|e| {
                    ExtractionError::Archive(format!(
                        "Failed to open archive for read/write reclamation: {}",
                        e
                    ))
                })?;
            let punch_block_size = get_sparse_granularity(archive_path);
            let puncher = ArchiveHolePuncher::with_block_size(
                puncher_file,
                inspection.file_size,
                inspection.central_directory_offset,
                punch_block_size,
            );
            (Some(file), Some(puncher), None)
        } else {
            let file = open_sequential_read(archive_path).map_err(|e| {
                ExtractionError::Archive(format!("Failed to open archive for extraction: {}", e))
            })?;
            (Some(file), None, None)
        };

        // 3. Ensure destination directory exists and canonicalize (P1-04)
        std::fs::create_dir_all(&options.destination).map_err(|e| ExtractionError::Io {
            entry: options.destination.to_string_lossy().to_string(),
            source: e,
        })?;
        let destination = options
            .destination
            .canonicalize()
            .unwrap_or_else(|_| options.destination.clone());

        // File locking for destination directory (P2-13)
        let state_dir = options
            .state_dir
            .clone()
            .unwrap_or_else(|| destination.join(".unpackr"));
        let _dest_lock = DestinationLock::acquire(&state_dir)?;

        // 4. Setup or load Job Manifest State
        let job_id = JobId::generate(archive_path, &inspection.identity);
        let manifest_path = match &options.state_dir {
            Some(dir) => dir.join(job_id.as_str()).join("manifest.json"),
            None => destination.join(".unpackr").join("manifest.json"),
        };

        let mut tracker = if manifest_path.exists() {
            let mut tr = StateTracker::load_from_file(&manifest_path).map_err(|e| {
                ExtractionError::Archive(format!("Failed to load existing manifest: {}", e))
            })?;
            // Verify archive identity
            tr.verify_archive_identity_with_password(archive_path, password_bytes)
                .map_err(|e| {
                    ExtractionError::Archive(format!(
                        "Existing manifest archive validation failed: {}",
                        e
                    ))
                })?;
            // Reconcile and clean any in-flight state from interrupted previous run
            tr.reconcile_and_clean(false, false).map_err(|e| {
                ExtractionError::Archive(format!("Failed to reconcile state: {}", e))
            })?;
            tr
        } else {
            let mut manifest =
                ExtractionManifest::create_new(job_id.as_str(), &inspection, &destination)
                    .map_err(|e| {
                        ExtractionError::Archive(format!("Failed to initialize manifest: {}", e))
                    })?;
            manifest.stream_reclaim = Some(options.stream_reclaim);
            manifest.min_free_bytes = options.min_free_bytes;
            manifest.max_disk_overhead = options.max_disk_overhead;
            manifest.stream_reclaim_interval_bytes = Some(options.stream_reclaim_interval_bytes);
            if let Some(mode) = resolved_reclaim_mode {
                manifest.reclaim_mode = Some(mode);
            }
            manifest.save_atomic(&manifest_path).map_err(|e| {
                ExtractionError::Archive(format!("Failed to save initial manifest: {}", e))
            })?;

            // Also mirror manifest in global jobs directory if available (when using default state_dir)
            if options.state_dir.is_none() {
                if let Some(global_dir) = global_jobs_dir() {
                    let global_manifest_path =
                        global_dir.join(job_id.as_str()).join("manifest.json");
                    let _ = manifest.save_atomic(&global_manifest_path);
                }
            }

            StateTracker::new(manifest, manifest_path.clone())
        };

        let initial_archive_phys = if inspection.is_multi_volume && !inspection.volumes.is_empty() {
            inspection
                .volumes
                .iter()
                .map(|v| get_physical_allocated_bytes(v).unwrap_or(0))
                .fold(0u64, |acc, b| acc.saturating_add(b))
                .max(inspection.file_size.min(1))
        } else {
            get_physical_allocated_bytes(archive_path).unwrap_or(inspection.file_size)
        };
        let (initial_dest_free_bytes, initial_archive_free_bytes) =
            if options.max_disk_overhead.is_some() {
                let d = get_free_disk_bytes(&destination).map_err(|e| {
                    ExtractionError::InsufficientDiskSpace {
                        available: 0,
                        required: options.max_disk_overhead.unwrap_or(0),
                        reason: format!(
                            "Failed to query initial free disk space on destination ({:?}): {}",
                            destination, e
                        ),
                    }
                })?;
                let a = get_free_disk_bytes(archive_path).map_err(|e| {
                    ExtractionError::InsufficientDiskSpace {
                        available: 0,
                        required: options.max_disk_overhead.unwrap_or(0),
                        reason: format!(
                            "Failed to query initial free disk space on archive ({:?}): {}",
                            archive_path, e
                        ),
                    }
                })?;
                (Some(d), Some(a))
            } else {
                (
                    get_free_disk_bytes(&destination).ok(),
                    get_free_disk_bytes(archive_path).ok(),
                )
            };

        if inspection.format.is_tar() {
            #[cfg(feature = "tar")]
            {
                let stream_params = StreamPassParams {
                    archive_path,
                    destination: &destination,
                    manifest_path: &manifest_path,
                    entries: &inspection.entries,
                    total_uncompressed_archive_size: inspection.total_uncompressed_size,
                    total_compressed_archive_size: inspection.total_compressed_size,
                    collision_policy: options.collision_policy,
                    enable_sparse: options.enable_sparse,
                    max_compression_ratio: options.max_compression_ratio,
                    max_file_size: options.max_file_size,
                    max_total_size: options.max_total_size,
                    verbose: options.verbose,
                    quiet: options.quiet,
                    start_time,
                    initial_archive_phys,
                    already_extracted_bytes: 0,
                    delete_archive_after_verify: options.delete_archive_after_verify,
                    min_free_bytes: options.min_free_bytes,
                    max_disk_overhead: options.max_disk_overhead,
                    initial_dest_free_bytes,
                    initial_archive_free_bytes,
                    archive_file_size: inspection.file_size,
                    cancel_token,
                    pause_token,
                    has_password: false,
                    matcher: &matcher,
                };
                return process_tar_entries(
                    inspection.format,
                    &mut tracker,
                    stream_params,
                    on_progress,
                );
            }
            #[cfg(not(feature = "tar"))]
            {
                return Err(ExtractionError::TarFeatureDisabled);
            }
        }

        if inspection.format.is_sevenz() {
            #[cfg(feature = "sevenz")]
            {
                let session = SevenZExtractor::open(archive_path, password_bytes)
                    .map_err(map_inspect_error)?;
                let stream_params = StreamPassParams {
                    archive_path,
                    destination: &destination,
                    manifest_path: &manifest_path,
                    entries: &inspection.entries,
                    total_uncompressed_archive_size: inspection.total_uncompressed_size,
                    total_compressed_archive_size: inspection.total_compressed_size,
                    collision_policy: options.collision_policy,
                    enable_sparse: options.enable_sparse,
                    max_compression_ratio: options.max_compression_ratio,
                    max_file_size: options.max_file_size,
                    max_total_size: options.max_total_size,
                    verbose: options.verbose,
                    quiet: options.quiet,
                    start_time,
                    initial_archive_phys,
                    already_extracted_bytes: 0,
                    delete_archive_after_verify: options.delete_archive_after_verify,
                    min_free_bytes: options.min_free_bytes,
                    max_disk_overhead: options.max_disk_overhead,
                    initial_dest_free_bytes,
                    initial_archive_free_bytes,
                    archive_file_size: inspection.file_size,
                    cancel_token,
                    pause_token,
                    has_password: password_bytes.is_some(),
                    matcher: &matcher,
                };
                return process_sevenz_entries(session, &mut tracker, stream_params, on_progress);
            }
            #[cfg(not(feature = "sevenz"))]
            {
                return Err(ExtractionError::SevenZFeatureDisabled);
            }
        }

        if inspection.format.is_rar() {
            #[cfg(feature = "rar")]
            {
                let session =
                    RarExtractor::open(archive_path, password_bytes).map_err(map_inspect_error)?;
                let rar_params = RarProcessParams {
                    archive_path,
                    volumes: &inspection.volumes,
                    destination: &destination,
                    manifest_path: &manifest_path,
                    entries: &inspection.entries,
                    total_uncompressed_archive_size: inspection.total_uncompressed_size,
                    total_compressed_archive_size: inspection.total_compressed_size,
                    collision_policy: options.collision_policy,
                    enable_sparse: options.enable_sparse,
                    max_compression_ratio: options.max_compression_ratio,
                    max_file_size: options.max_file_size,
                    max_total_size: options.max_total_size,
                    verbose: options.verbose,
                    quiet: options.quiet,
                    start_time,
                    initial_archive_phys,
                    already_extracted_bytes: 0,
                    already_reclaimed_bytes: 0,
                    delete_archive_after_verify: options.delete_archive_after_verify,
                    min_free_bytes: options.min_free_bytes,
                    max_disk_overhead: options.max_disk_overhead,
                    initial_dest_free_bytes,
                    initial_archive_free_bytes,
                    archive_file_size: inspection.file_size,
                    central_directory_offset: inspection.central_directory_offset,
                    central_directory_size: inspection.central_directory_size,
                    initial_reclaimed_ranges: Vec::new(),
                    cancel_token,
                    pause_token,
                    has_password: password_bytes.is_some(),
                    matcher: &matcher,
                    stream_reclaim: options.stream_reclaim,
                    stream_reclaim_interval_bytes: options.stream_reclaim_interval_bytes,
                    stream_reclaim_supported: inspection.stream_reclaim_supported,
                };
                return process_rar_entries(
                    session,
                    puncher,
                    &mut tracker,
                    rar_params,
                    on_progress,
                );
            }
            #[cfg(not(feature = "rar"))]
            {
                return Err(ExtractionError::RarFeatureDisabled);
            }
        }

        let archive_file = zip_archive_file.expect("ZIP archive file handle opened");
        let ordered_entries = if tail_truncate_mode {
            sort_entries_tail_truncate(&inspection.entries)
        } else {
            sort_entries_by_order(&inspection.entries, options.entry_order)
        };
        let params = ProcessEntriesParams {
            archive_path,
            destination: &destination,
            manifest_path: &manifest_path,
            entries: &ordered_entries,
            total_uncompressed_archive_size: inspection.total_uncompressed_size,
            total_compressed_archive_size: inspection.total_compressed_size,
            collision_policy: options.collision_policy,
            enable_sparse: options.enable_sparse,
            max_compression_ratio: options.max_compression_ratio,
            max_file_size: options.max_file_size,
            verbose: options.verbose,
            quiet: options.quiet,
            start_time,
            initial_archive_phys,
            already_extracted_bytes: 0,
            already_reclaimed_bytes: 0,
            stream_reclaim: if tail_truncate_mode {
                false
            } else {
                options.stream_reclaim
            },
            stream_reclaim_interval_bytes: options.stream_reclaim_interval_bytes,
            io_buffer_bytes: clamp_io_buffer_bytes(options.io_buffer_bytes),
            delete_archive_after_verify: options.delete_archive_after_verify,
            min_free_bytes: options.min_free_bytes,
            max_disk_overhead: options.max_disk_overhead,
            initial_dest_free_bytes,
            initial_archive_free_bytes,
            archive_file_size: inspection.file_size,
            central_directory_offset: inspection.central_directory_offset,
            central_directory_size: inspection.central_directory_size,
            initial_reclaimed_ranges: Vec::new(),
            cancel_token,
            pause_token,
            password: password_bytes,
            matcher: &matcher,
            tail_truncate_mode,
        };

        process_entries(
            archive_file,
            puncher,
            tail_truncator,
            &mut tracker,
            params,
            on_progress,
        )
    }

    /// Resumes an interrupted extraction job, reconciling orphaned temporary files and incomplete entries.
    pub fn resume(
        job_id_or_path: &str,
        options: &ResumeOptions,
    ) -> Result<ExtractionSummary, ExtractionError> {
        Self::resume_with_progress(job_id_or_path, options, |_| {})
    }

    /// Resumes an interrupted extraction job with a real-time per-entry progress callback.
    pub fn resume_with_progress<F: FnMut(ExtractionProgress)>(
        job_id_or_path: &str,
        options: &ResumeOptions,
        on_progress: F,
    ) -> Result<ExtractionSummary, ExtractionError> {
        Self::resume_with_progress_and_cancel(job_id_or_path, options, on_progress, None)
    }

    /// Resumes an interrupted extraction job with a real-time per-entry progress callback and an optional cancellation token.
    pub fn resume_with_progress_and_cancel<F: FnMut(ExtractionProgress)>(
        job_id_or_path: &str,
        options: &ResumeOptions,
        on_progress: F,
        cancel_token: Option<Arc<AtomicBool>>,
    ) -> Result<ExtractionSummary, ExtractionError> {
        Self::resume_with_progress_and_control(
            job_id_or_path,
            options,
            on_progress,
            cancel_token,
            None,
        )
    }

    /// Resumes an interrupted extraction job with real-time progress callback plus optional cancel and pause tokens.
    pub fn resume_with_progress_and_control<F: FnMut(ExtractionProgress)>(
        job_id_or_path: &str,
        options: &ResumeOptions,
        on_progress: F,
        cancel_token: Option<Arc<AtomicBool>>,
        pause_token: Option<Arc<AtomicBool>>,
    ) -> Result<ExtractionSummary, ExtractionError> {
        let start_time = Instant::now();
        let _sleep_guard = SleepGuard::acquire(!options.allow_sleep);
        let matcher =
            SelectionMatcher::compile(&options.include_patterns, &options.exclude_patterns)?;

        // 1. Locate existing manifest
        let manifest_path =
            find_manifest_for_job(job_id_or_path, options.destination_override.as_deref())
                .ok_or_else(|| {
                    ExtractionError::Archive(format!(
                        "Could not locate extraction manifest for '{}'",
                        job_id_or_path
                    ))
                })?;

        // 2. Load tracker
        let mut tracker = StateTracker::load_from_file(&manifest_path)
            .map_err(|e| ExtractionError::Archive(format!("Failed to load manifest: {}", e)))?;

        // 3. Resolve archive path
        let archive_path = options
            .archive_override
            .clone()
            .unwrap_or_else(|| tracker.manifest.archive.path.clone());

        let is_tail_truncate_resume = tracker.manifest.reclaim_mode
            == Some(ReclaimMode::TailTruncate)
            && tracker.manifest.tail_truncated_offset.is_some();

        if !archive_path.exists()
            && !(is_tail_truncate_resume
                && matches!(tracker.manifest.tail_truncated_offset, Some(0)))
        {
            return Err(ExtractionError::Archive(format!(
                "Source archive not found at {:?}. If moved, specify --archive <path>",
                archive_path
            )));
        }

        let password_bytes = options.password.as_deref().map(str::as_bytes);

        // 4. Verify archive identity against initial inspection (using cached inspection if matched, P2-10)
        let maybe_inspection = tracker
            .verify_archive_identity_with_password(&archive_path, password_bytes)
            .map_err(|e| {
                ExtractionError::Archive(format!("Archive validation failed on resume: {}", e))
            })?;

        // 5. Inspect archive for entry metadata (rebuild directly from manifest on tail-truncated ZIP)
        let inspection = if is_tail_truncate_resume {
            rebuild_inspection_from_tail_truncated_manifest(&archive_path, &tracker.manifest)?
        } else {
            match maybe_inspection {
                Some(insp) => insp,
                None => ArchiveInspector::inspect_with_password(&archive_path, password_bytes)
                    .map_err(map_inspect_error)?,
            }
        };

        let effective_stream_reclaim = if options.reclaim_archive && !is_tail_truncate_resume {
            options.stream_reclaim || tracker.manifest.stream_reclaim.unwrap_or(false)
        } else {
            false
        };

        let effective_reclaim_archive = options.reclaim_archive || is_tail_truncate_resume;
        let resolved_reclaim_mode = validate_extraction_preflight(
            &archive_path,
            &inspection,
            effective_reclaim_archive,
            options.stream_reclaim,
            effective_stream_reclaim,
            options.reclaim_mode,
            !matcher.is_empty(),
            options.max_entries,
            options.max_total_size,
            password_bytes.is_some(),
            is_tail_truncate_resume,
        )?;
        let tail_truncate_mode =
            is_tail_truncate_resume || resolved_reclaim_mode == Some(ReclaimMode::TailTruncate);

        #[cfg(not(feature = "rar"))]
        if inspection.format.is_rar() {
            return Err(ExtractionError::RarFeatureDisabled);
        }
        #[cfg(not(feature = "tar"))]
        if inspection.format.is_tar() {
            return Err(ExtractionError::TarFeatureDisabled);
        }
        #[cfg(not(feature = "sevenz"))]
        if inspection.format.is_sevenz() {
            return Err(ExtractionError::SevenZFeatureDisabled);
        }

        let raw_dest = options
            .destination_override
            .clone()
            .unwrap_or_else(|| tracker.manifest.destination.clone());
        let collision_policy = options.collision_policy.unwrap_or(CollisionPolicy::Fail);

        if options.dry_run {
            return run_dry_run(
                &archive_path,
                &raw_dest,
                manifest_path,
                tracker.manifest.job_id.clone(),
                &inspection,
                collision_policy,
                options.max_compression_ratio,
                options.max_file_size,
                &matcher,
                start_time,
            );
        }

        // 6. Resolve and canonicalize destination (P1-04)
        std::fs::create_dir_all(&raw_dest).map_err(|e| ExtractionError::Io {
            entry: raw_dest.to_string_lossy().to_string(),
            source: e,
        })?;
        let destination = raw_dest.canonicalize().unwrap_or_else(|_| raw_dest.clone());

        // File locking for destination directory (P2-13)
        let state_dir = manifest_path.parent().unwrap_or(&destination);
        let _dest_lock = DestinationLock::acquire(state_dir)?;

        // 7. Reconcile state and clean orphaned temporary files
        let rec_summary = tracker
            .reconcile_and_clean(options.retry_failed, options.verify_existing)
            .map_err(|e| ExtractionError::Archive(format!("State reconciliation failed: {}", e)))?;

        if options.verbose {
            println!(
                "Reconciliation complete: {} orphaned files removed, {} interrupted entries reset, {} recovered as verified, {} pending",
                rec_summary.orphaned_tmp_files_removed,
                rec_summary.interrupted_entries_reset,
                rec_summary.recovered_verified_entries,
                rec_summary.pending_entries
            );
        }

        // 8. Open archive for streaming decompression and optional in-place reclamation
        let effective_min_free_bytes = options.min_free_bytes.or(tracker.manifest.min_free_bytes);
        let effective_max_disk_overhead = options
            .max_disk_overhead
            .or(tracker.manifest.max_disk_overhead);
        let effective_stream_interval =
            if options.stream_reclaim_interval_bytes != DEFAULT_STREAM_RECLAIM_INTERVAL_BYTES {
                options.stream_reclaim_interval_bytes
            } else {
                tracker
                    .manifest
                    .stream_reclaim_interval_bytes
                    .unwrap_or(DEFAULT_STREAM_RECLAIM_INTERVAL_BYTES)
            };

        let (zip_archive_file, puncher, tail_truncator) =
            if inspection.format.is_tar() || inspection.format.is_sevenz() {
                (None, None, None)
            } else if inspection.format.is_rar() {
                let puncher = if options.reclaim_archive {
                    check_reclaim_writable(&archive_path).map_err(|e| {
                        ExtractionError::Archive(format!(
                            "Archive is not writable for in-place reclamation on resume: {}",
                            e
                        ))
                    })?;
                    let puncher_file = std::fs::OpenOptions::new()
                        .read(true)
                        .write(true)
                        .open(&archive_path)
                        .map_err(|e| {
                            ExtractionError::Archive(format!(
                                "Failed to open archive for read/write reclamation on resume: {}",
                                e
                            ))
                        })?;
                    let punch_block_size = get_sparse_granularity(&archive_path);
                    Some(ArchiveHolePuncher::with_block_size(
                        puncher_file,
                        inspection.file_size,
                        inspection.central_directory_offset,
                        punch_block_size,
                    ))
                } else {
                    None
                };
                (None, puncher, None)
            } else if tail_truncate_mode {
                if !archive_path.exists() {
                    // Already truncated to 0 and unlinked; create no handles, summary only.
                    let placeholder = File::open(
                        options
                            .destination_override
                            .as_deref()
                            .unwrap_or(&destination),
                    )
                    .map_err(|e| ExtractionError::Io {
                        entry: archive_path.to_string_lossy().to_string(),
                        source: e,
                    })?;
                    (Some(placeholder), None, None)
                } else {
                    check_reclaim_writable(&archive_path).map_err(|e| {
                        ExtractionError::Archive(format!(
                            "Archive is not writable for tail-truncation resume: {}",
                            e
                        ))
                    })?;
                    let file = open_sequential_read(&archive_path).map_err(|e| {
                        ExtractionError::Archive(format!(
                            "Failed to open archive for sequential tail-truncate resume: {}",
                            e
                        ))
                    })?;
                    let trunc_file = std::fs::OpenOptions::new()
                        .read(true)
                        .write(true)
                        .open(&archive_path)
                        .map_err(|e| {
                            ExtractionError::Archive(format!(
                                "Failed to open archive for tail-truncation resume: {}",
                                e
                            ))
                        })?;
                    let truncator = ArchiveTailTruncator::new(trunc_file, 0).map_err(|e| {
                        ExtractionError::Archive(format!(
                            "Failed to initialize archive tail truncator on resume: {}",
                            e
                        ))
                    })?;
                    (Some(file), None, Some(truncator))
                }
            } else if options.reclaim_archive {
                check_reclaim_writable(&archive_path).map_err(|e| {
                    ExtractionError::Archive(format!(
                        "Archive is not writable for in-place reclamation on resume: {}",
                        e
                    ))
                })?;
                let file = open_sequential_read(&archive_path).map_err(|e| {
                    ExtractionError::Archive(format!(
                        "Failed to open archive for sequential resume: {}",
                        e
                    ))
                })?;
                let puncher_file = std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&archive_path)
                    .map_err(|e| {
                        ExtractionError::Archive(format!(
                            "Failed to open archive for read/write reclamation on resume: {}",
                            e
                        ))
                    })?;
                let punch_block_size = get_sparse_granularity(&archive_path);
                let puncher = ArchiveHolePuncher::with_block_size(
                    puncher_file,
                    inspection.file_size,
                    inspection.central_directory_offset,
                    punch_block_size,
                );
                (Some(file), Some(puncher), None)
            } else {
                let file = open_sequential_read(&archive_path).map_err(|e| {
                    ExtractionError::Archive(format!("Failed to open archive for resume: {}", e))
                })?;
                (Some(file), None, None)
            };

        let initial_archive_phys = if inspection.is_multi_volume && !inspection.volumes.is_empty() {
            inspection
                .volumes
                .iter()
                .map(|v| get_physical_allocated_bytes(v).unwrap_or(0))
                .fold(0u64, |acc, b| acc.saturating_add(b))
                .max(inspection.file_size.min(1))
        } else {
            get_physical_allocated_bytes(&archive_path).unwrap_or(inspection.file_size)
        };
        let (initial_dest_free_bytes, initial_archive_free_bytes) =
            if effective_max_disk_overhead.is_some() {
                let d = get_free_disk_bytes(&destination).map_err(|e| {
                    ExtractionError::InsufficientDiskSpace {
                        available: 0,
                        required: effective_max_disk_overhead.unwrap_or(0),
                        reason: format!(
                            "Failed to query initial free disk space on destination ({:?}): {}",
                            destination, e
                        ),
                    }
                })?;
                let a = get_free_disk_bytes(&archive_path).map_err(|e| {
                    ExtractionError::InsufficientDiskSpace {
                        available: 0,
                        required: effective_max_disk_overhead.unwrap_or(0),
                        reason: format!(
                            "Failed to query initial free disk space on archive ({:?}): {}",
                            archive_path, e
                        ),
                    }
                })?;
                (Some(d), Some(a))
            } else {
                (
                    get_free_disk_bytes(&destination).ok(),
                    get_free_disk_bytes(&archive_path).ok(),
                )
            };
        let punch_granularity = get_sparse_granularity(&archive_path);

        let mut already_extracted_bytes = 0u64;
        let mut already_reclaimed_bytes = 0u64;
        let mut initial_reclaimed_ranges: Vec<(u64, u64)> = Vec::new();
        for entry in &inspection.entries {
            if let Some(record) = tracker.manifest.entries.get(&entry.name) {
                if matches!(record.state, EntryState::Verified | EntryState::Reclaimed)
                    && !entry.is_dir
                {
                    already_extracted_bytes += entry.uncompressed_size;
                }
                if tail_truncate_mode {
                    continue;
                }
                if matches!(record.state, EntryState::Reclaimed) && !entry.is_dir {
                    if let Some((rs, len)) =
                        crate::reclamation::puncher::compute_inward_reclaim_range(
                            entry.data_offset,
                            entry.compressed_size,
                            punch_granularity,
                        )
                    {
                        already_reclaimed_bytes += len;
                        merge_byte_range(&mut initial_reclaimed_ranges, rs, rs.saturating_add(len));
                    }
                } else if let Some(last_p) = record.last_punched_offset {
                    if last_p > entry.data_offset {
                        merge_byte_range(
                            &mut initial_reclaimed_ranges,
                            entry.data_offset,
                            last_p.min(entry.data_end_offset()),
                        );
                    }
                }
            }
        }
        if tail_truncate_mode {
            if let Some(trunc_off) = tracker.manifest.tail_truncated_offset {
                already_reclaimed_bytes = tracker.manifest.archive.size.saturating_sub(trunc_off);
                if trunc_off < tracker.manifest.archive.size {
                    merge_byte_range(
                        &mut initial_reclaimed_ranges,
                        trunc_off,
                        tracker.manifest.archive.size,
                    );
                }
            }
        }

        if inspection.format.is_tar() {
            #[cfg(feature = "tar")]
            {
                let stream_params = StreamPassParams {
                    archive_path: &archive_path,
                    destination: &destination,
                    manifest_path: &manifest_path,
                    entries: &inspection.entries,
                    total_uncompressed_archive_size: inspection.total_uncompressed_size,
                    total_compressed_archive_size: inspection.total_compressed_size,
                    collision_policy,
                    enable_sparse: options.enable_sparse,
                    max_compression_ratio: options.max_compression_ratio,
                    max_file_size: options.max_file_size,
                    max_total_size: options.max_total_size,
                    verbose: options.verbose,
                    quiet: options.quiet,
                    start_time,
                    initial_archive_phys,
                    already_extracted_bytes,
                    delete_archive_after_verify: options.delete_archive_after_verify,
                    min_free_bytes: effective_min_free_bytes,
                    max_disk_overhead: effective_max_disk_overhead,
                    initial_dest_free_bytes,
                    initial_archive_free_bytes,
                    archive_file_size: inspection.file_size,
                    cancel_token,
                    pause_token,
                    has_password: false,
                    matcher: &matcher,
                };
                return process_tar_entries(
                    inspection.format,
                    &mut tracker,
                    stream_params,
                    on_progress,
                );
            }
            #[cfg(not(feature = "tar"))]
            {
                return Err(ExtractionError::TarFeatureDisabled);
            }
        }

        if inspection.format.is_sevenz() {
            #[cfg(feature = "sevenz")]
            {
                let session = SevenZExtractor::open(&archive_path, password_bytes)
                    .map_err(map_inspect_error)?;
                let stream_params = StreamPassParams {
                    archive_path: &archive_path,
                    destination: &destination,
                    manifest_path: &manifest_path,
                    entries: &inspection.entries,
                    total_uncompressed_archive_size: inspection.total_uncompressed_size,
                    total_compressed_archive_size: inspection.total_compressed_size,
                    collision_policy,
                    enable_sparse: options.enable_sparse,
                    max_compression_ratio: options.max_compression_ratio,
                    max_file_size: options.max_file_size,
                    max_total_size: options.max_total_size,
                    verbose: options.verbose,
                    quiet: options.quiet,
                    start_time,
                    initial_archive_phys,
                    already_extracted_bytes,
                    delete_archive_after_verify: options.delete_archive_after_verify,
                    min_free_bytes: effective_min_free_bytes,
                    max_disk_overhead: effective_max_disk_overhead,
                    initial_dest_free_bytes,
                    initial_archive_free_bytes,
                    archive_file_size: inspection.file_size,
                    cancel_token,
                    pause_token,
                    has_password: password_bytes.is_some(),
                    matcher: &matcher,
                };
                return process_sevenz_entries(session, &mut tracker, stream_params, on_progress);
            }
            #[cfg(not(feature = "sevenz"))]
            {
                return Err(ExtractionError::SevenZFeatureDisabled);
            }
        }

        if inspection.format.is_rar() {
            #[cfg(feature = "rar")]
            {
                let session =
                    RarExtractor::open(&archive_path, password_bytes).map_err(map_inspect_error)?;
                let rar_params = RarProcessParams {
                    archive_path: &archive_path,
                    volumes: &inspection.volumes,
                    destination: &destination,
                    manifest_path: &manifest_path,
                    entries: &inspection.entries,
                    total_uncompressed_archive_size: inspection.total_uncompressed_size,
                    total_compressed_archive_size: inspection.total_compressed_size,
                    collision_policy,
                    enable_sparse: options.enable_sparse,
                    max_compression_ratio: options.max_compression_ratio,
                    max_file_size: options.max_file_size,
                    max_total_size: options.max_total_size,
                    verbose: options.verbose,
                    quiet: options.quiet,
                    start_time,
                    initial_archive_phys,
                    already_extracted_bytes,
                    already_reclaimed_bytes,
                    delete_archive_after_verify: options.delete_archive_after_verify,
                    min_free_bytes: effective_min_free_bytes,
                    max_disk_overhead: effective_max_disk_overhead,
                    initial_dest_free_bytes,
                    initial_archive_free_bytes,
                    archive_file_size: inspection.file_size,
                    central_directory_offset: inspection.central_directory_offset,
                    central_directory_size: inspection.central_directory_size,
                    initial_reclaimed_ranges,
                    cancel_token,
                    pause_token,
                    has_password: password_bytes.is_some(),
                    matcher: &matcher,
                    stream_reclaim: effective_stream_reclaim,
                    stream_reclaim_interval_bytes: effective_stream_interval,
                    stream_reclaim_supported: inspection.stream_reclaim_supported,
                };
                return process_rar_entries(
                    session,
                    puncher,
                    &mut tracker,
                    rar_params,
                    on_progress,
                );
            }
            #[cfg(not(feature = "rar"))]
            {
                return Err(ExtractionError::RarFeatureDisabled);
            }
        }

        let archive_file = zip_archive_file.expect("ZIP archive file handle opened");
        let ordered_entries = if tail_truncate_mode {
            sort_entries_tail_truncate(&inspection.entries)
        } else {
            sort_entries_by_order(&inspection.entries, options.entry_order)
        };
        let params = ProcessEntriesParams {
            archive_path: &archive_path,
            destination: &destination,
            manifest_path: &manifest_path,
            entries: &ordered_entries,
            total_uncompressed_archive_size: inspection.total_uncompressed_size,
            total_compressed_archive_size: inspection.total_compressed_size,
            collision_policy,
            enable_sparse: options.enable_sparse,
            max_compression_ratio: options.max_compression_ratio,
            max_file_size: options.max_file_size,
            verbose: options.verbose,
            quiet: options.quiet,
            start_time,
            initial_archive_phys,
            already_extracted_bytes,
            already_reclaimed_bytes,
            stream_reclaim: if tail_truncate_mode {
                false
            } else {
                effective_stream_reclaim
            },
            stream_reclaim_interval_bytes: effective_stream_interval,
            io_buffer_bytes: clamp_io_buffer_bytes(options.io_buffer_bytes),
            delete_archive_after_verify: options.delete_archive_after_verify,
            min_free_bytes: effective_min_free_bytes,
            max_disk_overhead: effective_max_disk_overhead,
            initial_dest_free_bytes,
            initial_archive_free_bytes,
            archive_file_size: inspection.file_size,
            central_directory_offset: inspection.central_directory_offset,
            central_directory_size: inspection.central_directory_size,
            initial_reclaimed_ranges,
            cancel_token,
            pause_token,
            password: password_bytes,
            matcher: &matcher,
            tail_truncate_mode,
        };

        process_entries(
            archive_file,
            puncher,
            tail_truncator,
            &mut tracker,
            params,
            on_progress,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::TempDir;

    struct SyntheticZipEntry<'a> {
        name: &'a str,
        method: u16,
        flags: u16,
        compressed: &'a [u8],
        uncompressed: &'a [u8],
    }

    /// Minimal raw ZIP writer supporting Stored (0) and Zstd (93) plus optional flags.
    fn write_synthetic_zip(path: &Path, entries: &[SyntheticZipEntry<'_>]) {
        let mut f = File::create(path).unwrap();
        let mut cd = Vec::new();
        let mut offset = 0u64;

        for e in entries {
            let (name, method, flags, compressed, uncompressed) =
                (e.name, e.method, e.flags, e.compressed, e.uncompressed);
            let mut hasher = crc32fast::Hasher::new();
            hasher.update(uncompressed);
            let crc = hasher.finalize();
            let name_bytes = name.as_bytes();

            // Local file header (30 bytes)
            let mut lfh = Vec::with_capacity(30 + name_bytes.len());
            lfh.extend_from_slice(&0x04034b50u32.to_le_bytes());
            lfh.extend_from_slice(&45u16.to_le_bytes()); // ver needed
            lfh.extend_from_slice(&flags.to_le_bytes());
            lfh.extend_from_slice(&method.to_le_bytes());
            lfh.extend_from_slice(&0u16.to_le_bytes()); // mod time
            lfh.extend_from_slice(&0u16.to_le_bytes()); // mod date
            lfh.extend_from_slice(&crc.to_le_bytes());
            lfh.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
            lfh.extend_from_slice(&(uncompressed.len() as u32).to_le_bytes());
            lfh.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            lfh.extend_from_slice(&0u16.to_le_bytes()); // extra len
            lfh.extend_from_slice(name_bytes);

            f.write_all(&lfh).unwrap();
            f.write_all(compressed).unwrap();

            // Central directory header (46 bytes)
            cd.extend_from_slice(&0x02014b50u32.to_le_bytes());
            cd.extend_from_slice(&45u16.to_le_bytes()); // ver made
            cd.extend_from_slice(&45u16.to_le_bytes()); // ver needed
            cd.extend_from_slice(&flags.to_le_bytes());
            cd.extend_from_slice(&method.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&crc.to_le_bytes());
            cd.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(uncompressed.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes()); // extra len
            cd.extend_from_slice(&0u16.to_le_bytes()); // comment len
            cd.extend_from_slice(&0u16.to_le_bytes()); // disk start
            cd.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
            cd.extend_from_slice(&0u32.to_le_bytes()); // external attrs
            cd.extend_from_slice(&(offset as u32).to_le_bytes());
            cd.extend_from_slice(name_bytes);

            offset += lfh.len() as u64 + compressed.len() as u64;
        }

        let cd_offset = offset;
        let cd_size = cd.len() as u64;
        f.write_all(&cd).unwrap();

        // EOCD (22 bytes)
        let mut eocd = Vec::with_capacity(22);
        eocd.extend_from_slice(&0x06054b50u32.to_le_bytes());
        eocd.extend_from_slice(&0u16.to_le_bytes());
        eocd.extend_from_slice(&0u16.to_le_bytes());
        eocd.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        eocd.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        eocd.extend_from_slice(&(cd_size as u32).to_le_bytes());
        eocd.extend_from_slice(&(cd_offset as u32).to_le_bytes());
        eocd.extend_from_slice(&0u16.to_le_bytes());
        f.write_all(&eocd).unwrap();
        f.flush().unwrap();
    }

    #[cfg(feature = "zstd")]
    fn make_pseudo_random_bytes(len: usize, seed: u64) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        let mut x = seed;
        for _ in 0..len {
            // xorshift64 so Zstd cannot over-compress it (mimics real game assets!)
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            out.push((x >> 24) as u8);
        }
        out
    }

    #[cfg(feature = "zstd")]
    #[test]
    fn test_zstd_multiframe_and_stored_stream_reclaim() {
        let dir = TempDir::new().unwrap();
        let zip_path = dir.path().join("synthetic_zstd.zip");
        let dest_dir = dir.path().join("out");

        // 1. Multi-frame concatenated Zstd entry (~6 MiB incompressible so compressed stays ~6 MiB!)
        let part1 = make_pseudo_random_bytes(3 * 1024 * 1024, 0x1111_2222_3333_4444);
        let part2 = make_pseudo_random_bytes(3 * 1024 * 1024, 0x5555_6666_7777_8888);
        let mut multi_uncomp = Vec::with_capacity(part1.len() + part2.len());
        multi_uncomp.extend_from_slice(&part1);
        multi_uncomp.extend_from_slice(&part2);

        let mut multi_comp = zstd::stream::encode_all(&part1[..], 1).unwrap();
        multi_comp.extend_from_slice(&zstd::stream::encode_all(&part2[..], 1).unwrap());

        // 2. Stored entry (~4 MiB)
        let stored_data = make_pseudo_random_bytes(4 * 1024 * 1024, 0x9999_AAAA_BBBB_CCCC);

        write_synthetic_zip(
            &zip_path,
            &[
                SyntheticZipEntry {
                    name: "pack/multi.bin",
                    method: 93,
                    flags: 0,
                    compressed: &multi_comp,
                    uncompressed: &multi_uncomp,
                },
                SyntheticZipEntry {
                    name: "pack/stored.bin",
                    method: 0,
                    flags: 0,
                    compressed: &stored_data,
                    uncompressed: &stored_data,
                },
            ],
        );

        let initial_phys = get_physical_allocated_bytes(&zip_path).unwrap();
        let mut seen_stream_reclaim_progress = false;

        let opts = ExtractionOptions {
            destination: dest_dir.clone(),
            collision_policy: CollisionPolicy::Fail,
            enable_sparse: true,
            max_compression_ratio: 100.0,
            reclaim_archive: true,
            stream_reclaim: true,
            stream_reclaim_interval_bytes: 512 * 1024, // 512 KiB so multiple mid-entry punches trigger
            io_buffer_bytes: 256 * 1024,
            min_free_bytes: Some(1024 * 1024),
            max_disk_overhead: Some(512 * 1024 * 1024),
            ..Default::default()
        };

        let summary = ExtractionEngine::extract_with_progress(&zip_path, &opts, |prog| {
            if prog.current_entry_index == 1 && prog.bytes_extracted < multi_uncomp.len() as u64 {
                seen_stream_reclaim_progress = true;
            }
        })
        .unwrap();

        assert!(
            seen_stream_reclaim_progress,
            "expected mid-entry reclamation progress during multi.bin"
        );
        assert_eq!(summary.extracted_files, 2);
        assert!(summary.reclaimed_archive_bytes > 0);
        assert!(summary.reclaimed_archive_bytes <= initial_phys + 65_536);
        assert!(summary.baseline_free_bytes.is_some());
        assert!(summary.min_free_bytes_observed.is_some());
        assert!(summary.final_free_bytes.is_some());
        assert!(summary.peak_net_overhead_bytes.is_some());
        assert!(summary.final_archive_physical_bytes.is_some());
        assert!(summary.elapsed_secs >= 0.0);
        // Accurate peak footprint must NOT double-count mid-entry reclaimed bytes
        assert!(
            summary.peak_disk_footprint_bytes < initial_phys + multi_uncomp.len() as u64,
            "peak footprint ({}) should stay well below gross un-reclaimed sum ({})",
            summary.peak_disk_footprint_bytes,
            initial_phys + multi_uncomp.len() as u64
        );

        // Verify manifest persists guardrails and last_punched_offset
        let manifest =
            crate::state::manifest::ExtractionManifest::load(&summary.manifest_path).unwrap();
        assert_eq!(manifest.stream_reclaim, Some(true));
        assert_eq!(manifest.min_free_bytes, Some(1024 * 1024));
        assert_eq!(manifest.max_disk_overhead, Some(512 * 1024 * 1024));
        assert_eq!(manifest.stream_reclaim_interval_bytes, Some(512 * 1024));
        assert!(manifest.entries["pack/multi.bin"]
            .last_punched_offset
            .is_some());

        // Verify byte-exact extracted files
        assert_eq!(
            std::fs::read(dest_dir.join("pack/multi.bin")).unwrap(),
            multi_uncomp
        );
        assert_eq!(
            std::fs::read(dest_dir.join("pack/stored.bin")).unwrap(),
            stored_data
        );

        // Verify physical archive size on disk actually shrank dramatically
        let final_phys = get_physical_allocated_bytes(&zip_path).unwrap();
        #[cfg(any(windows, target_os = "linux"))]
        assert!(
            final_phys < initial_phys / 4,
            "expected archive physical bytes ({}) to shrink drastically below initial ({})",
            final_phys,
            initial_phys
        );

        // Verify Central Directory / EOCD remain 100% readable after mid-entry reclamation
        let re_inspected = crate::archive::ZipInspector::inspect(&zip_path).unwrap();
        assert_eq!(re_inspected.total_entries, 2);
    }

    #[test]
    fn test_min_free_bytes_guardrail_aborts_cleanly() {
        let dir = TempDir::new().unwrap();
        let zip_path = dir.path().join("tiny.zip");
        let dest_dir = dir.path().join("out");
        let data = b"hello world";
        write_synthetic_zip(
            &zip_path,
            &[SyntheticZipEntry {
                name: "hello.txt",
                method: 0,
                flags: 0,
                compressed: data,
                uncompressed: data,
            }],
        );

        let opts = ExtractionOptions {
            destination: dest_dir.clone(),
            reclaim_archive: true,
            stream_reclaim: true,
            min_free_bytes: Some(u64::MAX),
            ..Default::default()
        };

        let err = ExtractionEngine::extract(&zip_path, &opts).unwrap_err();
        assert!(
            matches!(err, ExtractionError::InsufficientDiskSpace { .. }),
            "expected InsufficientDiskSpace, got {:?}",
            err
        );
        assert!(!dest_dir.join("hello.txt").exists());
    }

    #[test]
    fn test_stream_reclaim_requires_reclaim_archive() {
        let dir = TempDir::new().unwrap();
        let zip_path = dir.path().join("tiny.zip");
        let dest_dir = dir.path().join("out");
        let data = b"hello world";
        write_synthetic_zip(
            &zip_path,
            &[SyntheticZipEntry {
                name: "hello.txt",
                method: 0,
                flags: 0,
                compressed: data,
                uncompressed: data,
            }],
        );

        let opts = ExtractionOptions {
            destination: dest_dir,
            reclaim_archive: false,
            stream_reclaim: true,
            ..Default::default()
        };

        let err = ExtractionEngine::extract(&zip_path, &opts).unwrap_err();
        assert!(err.to_string().contains("--reclaim-archive"));
    }

    #[test]
    fn test_encrypted_entry_rejected() {
        let dir = TempDir::new().unwrap();
        let zip_path = dir.path().join("enc.zip");
        let dest_dir = dir.path().join("out");
        let data = b"secret";
        write_synthetic_zip(
            &zip_path,
            &[SyntheticZipEntry {
                name: "secret.txt",
                method: 0,
                flags: 0x0001,
                compressed: data,
                uncompressed: data,
            }],
        );

        let opts = ExtractionOptions {
            destination: dest_dir,
            ..Default::default()
        };

        let err = ExtractionEngine::extract(&zip_path, &opts).unwrap_err();
        assert!(
            matches!(err, ExtractionError::EncryptedEntry { .. }),
            "expected EncryptedEntry, got {:?}",
            err
        );
    }

    #[test]
    fn test_delete_archive_after_verify_success_and_skip_safety() {
        let dir = TempDir::new().unwrap();
        let data = b"verified payload for safe delete test";

        // 1. When an entry is skipped due to collision, archive must NOT be deleted.
        let zip_skip = dir.path().join("skip.zip");
        let dest_skip = dir.path().join("dest_skip");
        std::fs::create_dir_all(&dest_skip).unwrap();
        std::fs::write(dest_skip.join("file.txt"), b"existing").unwrap();
        write_synthetic_zip(
            &zip_skip,
            &[SyntheticZipEntry {
                name: "file.txt",
                method: 0,
                flags: 0,
                compressed: data,
                uncompressed: data,
            }],
        );
        let skip_opts = ExtractionOptions {
            destination: dest_skip,
            collision_policy: CollisionPolicy::Skip,
            delete_archive_after_verify: true,
            allow_sleep: true,
            ..Default::default()
        };
        let skip_summary = ExtractionEngine::extract(&zip_skip, &skip_opts).unwrap();
        assert_eq!(skip_summary.skipped_files, 1);
        assert!(!skip_summary.archive_deleted);
        assert!(zip_skip.exists());

        // 2. When all entries extract cleanly and verify passes with 0 failures, archive IS deleted.
        let zip_ok = dir.path().join("ok.zip");
        let dest_ok = dir.path().join("dest_ok");
        write_synthetic_zip(
            &zip_ok,
            &[SyntheticZipEntry {
                name: "file.txt",
                method: 0,
                flags: 0,
                compressed: data,
                uncompressed: data,
            }],
        );
        let ok_opts = ExtractionOptions {
            destination: dest_ok.clone(),
            reclaim_archive: true,
            delete_archive_after_verify: true,
            allow_sleep: true,
            ..Default::default()
        };
        let ok_summary = ExtractionEngine::extract(&zip_ok, &ok_opts).unwrap();
        assert!(ok_summary.archive_deleted);
        assert!(!zip_ok.exists());
        assert_eq!(std::fs::read(dest_ok.join("file.txt")).unwrap(), data);
    }

    #[test]
    fn test_entry_order_sorting_and_non_offset_reclaim_integrity() {
        let dir = TempDir::new().unwrap();
        let zip_path = dir.path().join("ordered.zip");
        let dest = dir.path().join("out");

        let large_compressible = vec![0x41u8; 512 * 1024];
        let mut comp_small = Vec::new();
        {
            use flate2::write::DeflateEncoder;
            use flate2::Compression;
            let mut enc = DeflateEncoder::new(&mut comp_small, Compression::best());
            enc.write_all(&large_compressible).unwrap();
            enc.finish().unwrap();
        }
        let stored_med = vec![0x5Au8; 192 * 1024];
        let tiny = b"tiny".to_vec();

        write_synthetic_zip(
            &zip_path,
            &[
                SyntheticZipEntry {
                    name: "a_large_comp.bin",
                    method: 8,
                    flags: 0,
                    compressed: &comp_small,
                    uncompressed: &large_compressible,
                },
                SyntheticZipEntry {
                    name: "b_stored_med.bin",
                    method: 0,
                    flags: 0,
                    compressed: &stored_med,
                    uncompressed: &stored_med,
                },
                SyntheticZipEntry {
                    name: "c_tiny.txt",
                    method: 0,
                    flags: 0,
                    compressed: &tiny,
                    uncompressed: &tiny,
                },
            ],
        );

        let insp = crate::archive::ZipInspector::inspect(&zip_path).unwrap();
        let by_offset = sort_entries_by_order(&insp.entries, EntryOrder::Offset);
        assert_eq!(by_offset[0].name, "a_large_comp.bin");

        let by_small = sort_entries_by_order(&insp.entries, EntryOrder::SmallestFirst);
        assert_eq!(by_small[0].name, "c_tiny.txt");
        assert_eq!(by_small[1].name, "b_stored_med.bin");
        assert_eq!(by_small[2].name, "a_large_comp.bin");

        let by_ratio = sort_entries_by_order(&insp.entries, EntryOrder::BestRatio);
        assert_eq!(by_ratio[2].name, "a_large_comp.bin");

        // Extract in BestRatio (non-offset) order with reclamation and verify integrity + intact CD.
        let opts = ExtractionOptions {
            destination: dest.clone(),
            reclaim_archive: true,
            stream_reclaim: true,
            entry_order: EntryOrder::BestRatio,
            allow_sleep: true,
            ..Default::default()
        };
        let summary = ExtractionEngine::extract(&zip_path, &opts).unwrap();
        assert_eq!(summary.extracted_files, 3);
        assert_eq!(
            std::fs::read(dest.join("a_large_comp.bin")).unwrap(),
            large_compressible
        );
        assert_eq!(
            std::fs::read(dest.join("b_stored_med.bin")).unwrap(),
            stored_med
        );
        assert_eq!(std::fs::read(dest.join("c_tiny.txt")).unwrap(), tiny);
        let re = crate::archive::ZipInspector::inspect(&zip_path).unwrap();
        assert_eq!(re.total_entries, 3);
    }

    #[cfg(feature = "rar")]
    fn has_rar_cli() -> bool {
        std::process::Command::new("rar")
            .arg("-?")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    #[cfg(feature = "rar")]
    fn run_rar(cwd: &Path, args: &[&str]) {
        let out = std::process::Command::new("rar")
            .args(args)
            .current_dir(cwd)
            .output()
            .expect("failed to run rar CLI");
        assert!(
            out.status.success(),
            "rar {:?} failed:\nstdout: {}\nstderr: {}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[cfg(feature = "rar")]
    #[test]
    fn test_rar_rejects_reclaim_on_solid_multivolume_encrypted_and_stream_reclaim() {
        if !has_rar_cli() {
            return;
        }
        let dir = TempDir::new().unwrap();
        let data_a: Vec<u8> = (0usize..128 * 1024)
            .map(|i| ((i.wrapping_mul(17)) % 251) as u8)
            .collect();
        let data_b: Vec<u8> = b"second-rar-payload-".repeat(4096);
        std::fs::write(dir.path().join("a.bin"), &data_a).unwrap();
        std::fs::write(dir.path().join("b.txt"), &data_b).unwrap();

        // 1. Solid RAR5: rejects --reclaim-archive and --stream-reclaim before creating dest
        let solid_path = dir.path().join("solid.rar");
        run_rar(
            dir.path(),
            &["a", "-ma5", "-s", "-m3", "solid.rar", "a.bin", "b.txt"],
        );
        let solid_dest = dir.path().join("dest_solid_rec");
        let err = ExtractionEngine::extract(
            &solid_path,
            &ExtractionOptions {
                destination: solid_dest.clone(),
                reclaim_archive: true,
                allow_sleep: true,
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(
            matches!(err, ExtractionError::UnsupportedReclaim { .. }),
            "expected UnsupportedReclaim for solid RAR, got {:?}",
            err
        );
        assert!(!solid_dest.exists());

        // Solid RAR5 extracts cleanly even if caller requests EntryOrder::BestRatio (forced to Offset)
        let solid_ok_dest = dir.path().join("dest_solid_ok");
        let summary = ExtractionEngine::extract(
            &solid_path,
            &ExtractionOptions {
                destination: solid_ok_dest.clone(),
                entry_order: EntryOrder::BestRatio,
                allow_sleep: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(summary.extracted_files, 2);
        assert_eq!(std::fs::read(solid_ok_dest.join("a.bin")).unwrap(), data_a);
        assert_eq!(std::fs::read(solid_ok_dest.join("b.txt")).unwrap(), data_b);
        let manifest =
            crate::state::manifest::ExtractionManifest::load(&summary.manifest_path).unwrap();
        assert_eq!(
            manifest.entries["a.bin"].blake3.as_deref(),
            Some(blake3::hash(&data_a).to_hex().as_str())
        );

        // 2. Non-solid RAR5: allows BOTH entry-level --reclaim-archive AND mid-entry --stream-reclaim
        let nonsolid_path = dir.path().join("nonsolid.rar");
        run_rar(
            dir.path(),
            &["a", "-ma5", "-s-", "-m0", "nonsolid.rar", "a.bin", "b.txt"],
        );
        // Solid RAR5 must still reject --stream-reclaim
        let solid_stream_dest = dir.path().join("dest_solid_stream");
        let err = ExtractionEngine::extract(
            &solid_path,
            &ExtractionOptions {
                destination: solid_stream_dest.clone(),
                reclaim_archive: true,
                stream_reclaim: true,
                allow_sleep: true,
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(
            matches!(err, ExtractionError::UnsupportedReclaim { .. }),
            "expected UnsupportedReclaim for solid RAR stream-reclaim, got {:?}",
            err
        );
        assert!(!solid_stream_dest.exists());

        let initial_phys = get_physical_allocated_bytes(&nonsolid_path).unwrap();
        let nonsolid_dest = dir.path().join("dest_nonsolid");
        let rec_summary = ExtractionEngine::extract(
            &nonsolid_path,
            &ExtractionOptions {
                destination: nonsolid_dest.clone(),
                reclaim_archive: true,
                allow_sleep: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(rec_summary.extracted_files, 2);
        assert!(rec_summary.reclaimed_archive_bytes > 0);
        assert_eq!(std::fs::read(nonsolid_dest.join("a.bin")).unwrap(), data_a);
        assert_eq!(std::fs::read(nonsolid_dest.join("b.txt")).unwrap(), data_b);
        let after_phys = get_physical_allocated_bytes(&nonsolid_path).unwrap();
        #[cfg(any(windows, target_os = "linux"))]
        assert!(
            after_phys < initial_phys,
            "expected physical bytes ({}) to shrink below initial ({})",
            after_phys,
            initial_phys
        );
        // Re-inspecting headers and resuming must succeed without touching already-verified files
        let tracker = StateTracker::load_from_file(&rec_summary.manifest_path).unwrap();
        assert!(tracker.verify_extracted_output().is_empty());
        let resumed = ExtractionEngine::resume(
            rec_summary.manifest_path.to_str().unwrap(),
            &ResumeOptions {
                reclaim_archive: true,
                allow_sleep: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(resumed.extracted_files, 2);

        // 3. Multi-volume RAR5: rejects --reclaim-archive, deletes ALL volumes on delete_archive_after_verify
        let mv_path = dir.path().join("mv.part1.rar");
        run_rar(
            dir.path(),
            &[
                "a", "-ma5", "-s-", "-m0", "-v60k", "mv.rar", "a.bin", "b.txt",
            ],
        );
        let mv_insp = ArchiveInspector::inspect(&mv_path).unwrap();
        assert!(mv_insp.is_multi_volume && mv_insp.volumes.len() > 1);
        let mv_rec_dest = dir.path().join("dest_mv_rec");
        let err = ExtractionEngine::extract(
            &mv_path,
            &ExtractionOptions {
                destination: mv_rec_dest.clone(),
                reclaim_archive: true,
                allow_sleep: true,
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(
            matches!(err, ExtractionError::UnsupportedReclaim { .. }),
            "expected UnsupportedReclaim for multi-volume RAR, got {:?}",
            err
        );
        assert!(!mv_rec_dest.exists());

        let mv_ok_dest = dir.path().join("dest_mv_ok");
        let mv_sum = ExtractionEngine::extract(
            &mv_path,
            &ExtractionOptions {
                destination: mv_ok_dest.clone(),
                delete_archive_after_verify: true,
                allow_sleep: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(mv_sum.archive_deleted);
        for vol in &mv_insp.volumes {
            assert!(!vol.exists(), "expected volume {:?} to be deleted", vol);
        }
        assert_eq!(std::fs::read(mv_ok_dest.join("a.bin")).unwrap(), data_a);
        assert_eq!(std::fs::read(mv_ok_dest.join("b.txt")).unwrap(), data_b);

        // 4. Encrypted entry (-p) RAR5: rejects cleanly before creating dest
        let enc_p_path = dir.path().join("enc_p.rar");
        run_rar(dir.path(), &["a", "-ma5", "-psecret", "enc_p.rar", "a.bin"]);
        let enc_p_dest = dir.path().join("dest_enc_p");
        let err = ExtractionEngine::extract(
            &enc_p_path,
            &ExtractionOptions {
                destination: enc_p_dest.clone(),
                reclaim_archive: true,
                allow_sleep: true,
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(
            matches!(err, ExtractionError::EncryptedEntry { .. }),
            "expected EncryptedEntry for -p RAR, got {:?}",
            err
        );
        assert!(!enc_p_dest.exists());

        // 5. Encrypted header (-hp) RAR5: rejects cleanly with EncryptedHeaders
        let enc_hp_path = dir.path().join("enc_hp.rar");
        run_rar(
            dir.path(),
            &["a", "-ma5", "-hpsecret", "enc_hp.rar", "a.bin"],
        );
        let enc_hp_dest = dir.path().join("dest_enc_hp");
        let err = ExtractionEngine::extract(
            &enc_hp_path,
            &ExtractionOptions {
                destination: enc_hp_dest.clone(),
                reclaim_archive: true,
                allow_sleep: true,
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(
            matches!(err, ExtractionError::EncryptedHeaders { .. }),
            "expected EncryptedHeaders for -hp RAR, got {:?}",
            err
        );
        assert!(!enc_hp_dest.exists());
    }

    #[cfg(not(feature = "rar"))]
    #[test]
    fn test_rar_feature_disabled_returns_clear_error() {
        let dir = TempDir::new().unwrap();
        let fake_rar = dir.path().join("sample.rar");
        std::fs::write(&fake_rar, crate::archive::RAR5_SIGNATURE).unwrap();
        let err = ExtractionEngine::extract(
            &fake_rar,
            &ExtractionOptions {
                destination: dir.path().join("out"),
                allow_sleep: true,
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(matches!(err, ExtractionError::RarFeatureDisabled));
    }

    #[cfg(not(feature = "tar"))]
    #[test]
    fn test_tar_feature_disabled_returns_clear_error() {
        let dir = TempDir::new().unwrap();
        let fake_tar = dir.path().join("sample.tar.gz");
        std::fs::write(&fake_tar, [0x1F, 0x8B, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00]).unwrap();
        let err = ExtractionEngine::extract(
            &fake_tar,
            &ExtractionOptions {
                destination: dir.path().join("out"),
                allow_sleep: true,
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(matches!(err, ExtractionError::TarFeatureDisabled));
        assert!(err.to_string().contains("--features tar"));
    }

    #[cfg(not(feature = "sevenz"))]
    #[test]
    fn test_sevenz_feature_disabled_returns_clear_error() {
        let dir = TempDir::new().unwrap();
        let fake_7z = dir.path().join("sample.7z");
        std::fs::write(&fake_7z, crate::archive::SEVENZ_SIGNATURE).unwrap();
        let err = ExtractionEngine::extract(
            &fake_7z,
            &ExtractionOptions {
                destination: dir.path().join("out"),
                allow_sleep: true,
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(matches!(err, ExtractionError::SevenZFeatureDisabled));
        assert!(err.to_string().contains("--features sevenz"));
    }

    /// Writes a synthetic ZIP archive allowing arbitrary per-entry extra fields and CRC override.
    struct SyntheticZipExtraEntry<'a> {
        name: &'a str,
        method: u16,
        flags: u16,
        crc32: u32,
        compressed: &'a [u8],
        uncompressed_len: u64,
        extra: &'a [u8],
        local_header_offset_override: Option<u64>,
    }

    fn write_synthetic_zip_with_extra(path: &Path, entries: &[SyntheticZipExtraEntry<'_>]) {
        let mut f = File::create(path).unwrap();
        let mut cd = Vec::new();
        let mut offset = 0u64;

        for e in entries {
            let name_bytes = e.name.as_bytes();
            let lfh_offset = e.local_header_offset_override.unwrap_or(offset);
            let mut lfh = Vec::with_capacity(30 + name_bytes.len() + e.extra.len());
            lfh.extend_from_slice(&0x04034b50u32.to_le_bytes());
            lfh.extend_from_slice(&45u16.to_le_bytes());
            lfh.extend_from_slice(&e.flags.to_le_bytes());
            lfh.extend_from_slice(&e.method.to_le_bytes());
            lfh.extend_from_slice(&0u16.to_le_bytes());
            lfh.extend_from_slice(&0u16.to_le_bytes());
            lfh.extend_from_slice(&e.crc32.to_le_bytes());
            lfh.extend_from_slice(&(e.compressed.len() as u32).to_le_bytes());
            lfh.extend_from_slice(&(e.uncompressed_len as u32).to_le_bytes());
            lfh.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            lfh.extend_from_slice(&(e.extra.len() as u16).to_le_bytes());
            lfh.extend_from_slice(name_bytes);
            lfh.extend_from_slice(e.extra);

            if e.local_header_offset_override.is_none() {
                f.write_all(&lfh).unwrap();
                f.write_all(e.compressed).unwrap();
                offset += lfh.len() as u64 + e.compressed.len() as u64;
            }

            cd.extend_from_slice(&0x02014b50u32.to_le_bytes());
            cd.extend_from_slice(&45u16.to_le_bytes());
            cd.extend_from_slice(&45u16.to_le_bytes());
            cd.extend_from_slice(&e.flags.to_le_bytes());
            cd.extend_from_slice(&e.method.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&e.crc32.to_le_bytes());
            cd.extend_from_slice(&(e.compressed.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(e.uncompressed_len as u32).to_le_bytes());
            cd.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            cd.extend_from_slice(&(e.extra.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&(lfh_offset as u32).to_le_bytes());
            cd.extend_from_slice(name_bytes);
            cd.extend_from_slice(e.extra);
        }

        let cd_offset = offset;
        let cd_size = cd.len() as u64;
        f.write_all(&cd).unwrap();

        let mut eocd = Vec::with_capacity(22);
        eocd.extend_from_slice(&0x06054b50u32.to_le_bytes());
        eocd.extend_from_slice(&0u16.to_le_bytes());
        eocd.extend_from_slice(&0u16.to_le_bytes());
        eocd.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        eocd.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        eocd.extend_from_slice(&(cd_size as u32).to_le_bytes());
        eocd.extend_from_slice(&(cd_offset as u32).to_le_bytes());
        eocd.extend_from_slice(&0u16.to_le_bytes());
        f.write_all(&eocd).unwrap();
        f.flush().unwrap();
    }

    fn zipcrypto_encrypt_bytes(password: &[u8], check_byte: u8, plain: &[u8]) -> Vec<u8> {
        let mut keys = [0x1234_5678u32, 0x2345_6789u32, 0x3456_7890u32];
        let crc32_byte = |crc: u32, b: u8| -> u32 {
            let mut c = crc ^ (b as u32);
            for _ in 0..8 {
                if (c & 1) != 0 {
                    c = (c >> 1) ^ 0xEDB8_8320;
                } else {
                    c >>= 1;
                }
            }
            c
        };
        let update = |k: &mut [u32; 3], b: u8| {
            k[0] = crc32_byte(k[0], b);
            k[1] = k[1].wrapping_add(k[0] & 0xFF);
            k[1] = k[1].wrapping_mul(134_775_813).wrapping_add(1);
            k[2] = crc32_byte(k[2], (k[1] >> 24) as u8);
        };
        let ks = |k2: u32| -> u8 {
            let t = (k2 & 0xFFFF) | 2;
            ((t.wrapping_mul(t ^ 1)) >> 8) as u8
        };
        for &b in password {
            update(&mut keys, b);
        }
        let mut hdr = [0x11u8; 12];
        hdr[11] = check_byte;
        let mut out = Vec::with_capacity(12 + plain.len());
        for &p in &hdr {
            out.push(p ^ ks(keys[2]));
            update(&mut keys, p);
        }
        for &p in plain {
            out.push(p ^ ks(keys[2]));
            update(&mut keys, p);
        }
        out
    }

    #[cfg(feature = "zip-aes")]
    fn winzip_aes256_encrypt_bytes(
        password: &[u8],
        salt: [u8; 16],
        plain: &[u8],
    ) -> (Vec<u8>, Vec<u8>) {
        use aes::cipher::{BlockCipherEncrypt, KeyInit};
        use aes::Aes256;
        use hmac::Mac;
        type HmacSha1 = hmac::Hmac<sha1::Sha1>;

        // PBKDF2-HMAC-SHA1 (1000 rounds) -> 32B enc + 32B mac + 2B verifier = 66B
        let mut derived = [0u8; 66];
        let mut written = 0usize;
        let mut block_idx = 1u32;
        while written < derived.len() {
            let mut h = <HmacSha1 as hmac::KeyInit>::new_from_slice(password).unwrap();
            h.update(&salt);
            h.update(&block_idx.to_be_bytes());
            let mut u: [u8; 20] = h.finalize().into_bytes().into();
            let mut t = u;
            for _ in 1..1000 {
                let mut h2 = <HmacSha1 as hmac::KeyInit>::new_from_slice(password).unwrap();
                h2.update(&u);
                u = h2.finalize().into_bytes().into();
                for (ti, ui) in t.iter_mut().zip(u.iter()) {
                    *ti ^= *ui;
                }
            }
            let take = (derived.len() - written).min(20);
            derived[written..written + take].copy_from_slice(&t[..take]);
            written += take;
            block_idx += 1;
        }
        let enc_key: [u8; 32] = derived[..32].try_into().unwrap();
        let mac_key: [u8; 32] = derived[32..64].try_into().unwrap();
        let verifier = [derived[64], derived[65]];

        let cipher = Aes256::new(&enc_key.into());
        let mut mac = <HmacSha1 as hmac::KeyInit>::new_from_slice(&mac_key).unwrap();
        let mut counter = 1u128;
        let mut ks = [0u8; 16];
        let mut ks_pos = 16usize;
        let mut ct = plain.to_vec();
        for b in &mut ct {
            if ks_pos >= 16 {
                let mut blk = counter.to_le_bytes().into();
                cipher.encrypt_block(&mut blk);
                ks = blk.into();
                counter += 1;
                ks_pos = 0;
            }
            *b ^= ks[ks_pos];
            ks_pos += 1;
        }
        mac.update(&ct);
        let tag = mac.finalize().into_bytes();

        let mut payload = Vec::with_capacity(16 + 2 + ct.len() + 10);
        payload.extend_from_slice(&salt);
        payload.extend_from_slice(&verifier);
        payload.extend_from_slice(&ct);
        payload.extend_from_slice(&tag[..10]);
        (payload, Vec::new())
    }

    #[cfg(feature = "zip-aes")]
    fn build_aes_extra(version: u16, strength: u8, actual_method: u16) -> Vec<u8> {
        let mut extra = Vec::with_capacity(11);
        extra.extend_from_slice(&0x9901u16.to_le_bytes());
        extra.extend_from_slice(&7u16.to_le_bytes());
        extra.extend_from_slice(&version.to_le_bytes());
        extra.extend_from_slice(b"AE");
        extra.push(strength);
        extra.extend_from_slice(&actual_method.to_le_bytes());
        extra
    }

    #[test]
    fn test_tail_truncate_shrinks_to_zero_and_resumes_after_cd_truncated() {
        let dir = TempDir::new().unwrap();
        let zip_path = dir.path().join("tail.zip");
        let dest = dir.path().join("out");

        let p1 = b"first entry payload - lowest offset! ".repeat(512);
        let p2 = b"second entry payload - middle offset! ".repeat(512);
        let p3 = b"third entry payload - highest offset! ".repeat(512);

        let mut comp2 = Vec::new();
        {
            use flate2::write::DeflateEncoder;
            let mut enc = DeflateEncoder::new(&mut comp2, flate2::Compression::fast());
            enc.write_all(&p2).unwrap();
            enc.finish().unwrap();
        }

        write_synthetic_zip(
            &zip_path,
            &[
                SyntheticZipEntry {
                    name: "01_first.bin",
                    method: 0,
                    flags: 0,
                    compressed: &p1,
                    uncompressed: &p1,
                },
                SyntheticZipEntry {
                    name: "02_second.bin",
                    method: 8,
                    flags: 0,
                    compressed: &comp2,
                    uncompressed: &p2,
                },
                SyntheticZipEntry {
                    name: "03_third.bin",
                    method: 0,
                    flags: 0,
                    compressed: &p3,
                    uncompressed: &p3,
                },
            ],
        );
        let initial_len = std::fs::metadata(&zip_path).unwrap().len();

        // 1. Mid-run cancel right after the first (highest-offset) entry completes.
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_cb = Arc::clone(&cancel);
        let mut order_seen = Vec::new();
        let err = ExtractionEngine::extract_with_progress_and_cancel(
            &zip_path,
            &ExtractionOptions {
                destination: dest.clone(),
                reclaim_archive: true,
                reclaim_mode: ReclaimMode::TailTruncate,
                allow_sleep: true,
                ..Default::default()
            },
            |prog| {
                if !prog.current_entry_name.is_empty()
                    && order_seen.last() != Some(&prog.current_entry_name)
                {
                    order_seen.push(prog.current_entry_name.clone());
                }
                if prog.current_entry_index == 1 && prog.current_entry_bytes > 0 {
                    cancel_cb.store(true, Ordering::Relaxed);
                }
            },
            Some(cancel),
        )
        .unwrap_err();
        assert!(err.to_string().to_lowercase().contains("cancel"));
        assert_eq!(
            order_seen[0], "03_third.bin",
            "must process highest offset first"
        );

        let mid_len = std::fs::metadata(&zip_path).unwrap().len();
        assert!(
            mid_len < initial_len && mid_len > 0,
            "expected partial truncation ({} < {} and > 0)",
            mid_len,
            initial_len
        );
        // EOCD/CD is already gone so ZipInspector MUST fail!
        assert!(crate::archive::ZipInspector::inspect(&zip_path).is_err());

        let manifest_path = dest.join(".unpackr").join("manifest.json");
        let mid_manifest = ExtractionManifest::load(&manifest_path).unwrap();
        assert_eq!(mid_manifest.reclaim_mode, Some(ReclaimMode::TailTruncate));
        assert_eq!(mid_manifest.tail_truncated_offset, Some(mid_len));
        assert_eq!(
            mid_manifest.entries["03_third.bin"].state,
            EntryState::Reclaimed
        );

        // 2. Resume directly from manifest + intact LFHs until truncated to 0 bytes!
        let summary = ExtractionEngine::resume(
            manifest_path.to_str().unwrap(),
            &ResumeOptions {
                reclaim_archive: true,
                reclaim_mode: ReclaimMode::TailTruncate,
                allow_sleep: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(summary.extracted_files, 3);
        assert_eq!(summary.reclaimed_archive_bytes, initial_len);
        assert_eq!(std::fs::metadata(&zip_path).unwrap().len(), 0);
        assert_eq!(std::fs::read(dest.join("01_first.bin")).unwrap(), p1);
        assert_eq!(std::fs::read(dest.join("02_second.bin")).unwrap(), p2);
        assert_eq!(std::fs::read(dest.join("03_third.bin")).unwrap(), p3);

        let final_manifest = ExtractionManifest::load(&manifest_path).unwrap();
        assert_eq!(final_manifest.tail_truncated_offset, Some(0));
        assert!(final_manifest
            .entries
            .values()
            .all(|e| e.state == EntryState::Reclaimed));

        // 3. Verify all upfront rejections BEFORE touching disk:
        let enc_zip = dir.path().join("enc_tail.zip");
        let data = b"secret";
        write_synthetic_zip(
            &enc_zip,
            &[SyntheticZipEntry {
                name: "s.txt",
                method: 0,
                flags: 0x0001,
                compressed: data,
                uncompressed: data,
            }],
        );
        let enc_dest = dir.path().join("enc_tail_dest");
        assert!(matches!(
            ExtractionEngine::extract(
                &enc_zip,
                &ExtractionOptions {
                    destination: enc_dest.clone(),
                    reclaim_archive: true,
                    reclaim_mode: ReclaimMode::TailTruncate,
                    password: Some("pw".into()),
                    allow_sleep: true,
                    ..Default::default()
                },
            ),
            Err(ExtractionError::UnsupportedReclaim { .. })
        ));
        assert!(!enc_dest.exists());

        // stream_reclaim + TailTruncate rejected
        let ok_zip = dir.path().join("ok_tail.zip");
        write_synthetic_zip(
            &ok_zip,
            &[SyntheticZipEntry {
                name: "a.txt",
                method: 0,
                flags: 0,
                compressed: data,
                uncompressed: data,
            }],
        );
        let sr_dest = dir.path().join("sr_tail_dest");
        assert!(matches!(
            ExtractionEngine::extract(
                &ok_zip,
                &ExtractionOptions {
                    destination: sr_dest.clone(),
                    reclaim_archive: true,
                    stream_reclaim: true,
                    reclaim_mode: ReclaimMode::TailTruncate,
                    allow_sleep: true,
                    ..Default::default()
                },
            ),
            Err(ExtractionError::UnsupportedStreamReclaim { .. })
        ));
        assert!(!sr_dest.exists());

        // selective filter + TailTruncate rejected
        let flt_dest = dir.path().join("flt_tail_dest");
        assert!(matches!(
            ExtractionEngine::extract(
                &ok_zip,
                &ExtractionOptions {
                    destination: flt_dest.clone(),
                    reclaim_archive: true,
                    reclaim_mode: ReclaimMode::TailTruncate,
                    include_patterns: vec!["*.txt".into()],
                    allow_sleep: true,
                    ..Default::default()
                },
            ),
            Err(ExtractionError::UnsupportedReclaim { .. })
        ));
        assert!(!flt_dest.exists());

        // overlapping ZIP + TailTruncate rejected
        let ov_zip = dir.path().join("ov.zip");
        write_synthetic_zip_with_extra(
            &ov_zip,
            &[
                SyntheticZipExtraEntry {
                    name: "a.bin",
                    method: 0,
                    flags: 0,
                    crc32: crc32fast::hash(data),
                    compressed: data,
                    uncompressed_len: data.len() as u64,
                    extra: &[],
                    local_header_offset_override: None,
                },
                SyntheticZipExtraEntry {
                    name: "b.bin",
                    method: 0,
                    flags: 0,
                    crc32: crc32fast::hash(data),
                    compressed: data,
                    uncompressed_len: data.len() as u64,
                    extra: &[],
                    local_header_offset_override: Some(0),
                },
            ],
        );
        let ov_dest = dir.path().join("ov_dest");
        assert!(matches!(
            ExtractionEngine::extract(
                &ov_zip,
                &ExtractionOptions {
                    destination: ov_dest.clone(),
                    reclaim_archive: true,
                    reclaim_mode: ReclaimMode::TailTruncate,
                    allow_sleep: true,
                    ..Default::default()
                },
            ),
            Err(ExtractionError::UnsupportedReclaim { .. })
        ));
        assert!(!ov_dest.exists());
    }

    #[test]
    fn test_encrypted_zip_zipcrypto_and_winzip_aes() {
        let dir = TempDir::new().unwrap();
        let password = "correct-horse-battery";
        let wrong_pw = "wrong-pw-never-echo";
        let plain = b"Top secret ZIP payload for ZipCrypto & WinZip AES! ".repeat(64);
        let crc = crc32fast::hash(&plain);

        // 1. ZipCrypto (Deflated)
        let mut deflated = Vec::new();
        {
            use flate2::write::DeflateEncoder;
            let mut enc = DeflateEncoder::new(&mut deflated, flate2::Compression::default());
            enc.write_all(&plain).unwrap();
            enc.finish().unwrap();
        }
        let zc_ct = zipcrypto_encrypt_bytes(password.as_bytes(), (crc >> 24) as u8, &deflated);
        let zc_zip = dir.path().join("zipcrypto.zip");
        write_synthetic_zip_with_extra(
            &zc_zip,
            &[SyntheticZipExtraEntry {
                name: "secret.txt",
                method: 8,
                flags: 0x0001,
                crc32: crc,
                compressed: &zc_ct,
                uncompressed_len: plain.len() as u64,
                extra: &[],
                local_header_offset_override: None,
            }],
        );

        // Missing password -> EncryptedEntry
        assert!(matches!(
            ExtractionEngine::extract(
                &zc_zip,
                &ExtractionOptions {
                    destination: dir.path().join("zc_missing"),
                    allow_sleep: true,
                    ..Default::default()
                },
            ),
            Err(ExtractionError::EncryptedEntry { .. })
        ));

        // Reclaim rejected even with valid password
        assert!(matches!(
            ExtractionEngine::extract(
                &zc_zip,
                &ExtractionOptions {
                    destination: dir.path().join("zc_reclaim"),
                    reclaim_archive: true,
                    password: Some(password.into()),
                    allow_sleep: true,
                    ..Default::default()
                },
            ),
            Err(ExtractionError::UnsupportedReclaim { .. })
        ));

        // Wrong password -> error without leaking password or temp files
        let zc_wrong = dir.path().join("zc_wrong");
        let err = ExtractionEngine::extract(
            &zc_zip,
            &ExtractionOptions {
                destination: zc_wrong.clone(),
                password: Some(wrong_pw.into()),
                allow_sleep: true,
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(!err.to_string().contains(wrong_pw));
        assert!(!zc_wrong.join("secret.txt").exists());
        assert!(std::fs::read_dir(&zc_wrong)
            .unwrap()
            .filter_map(|e| e.ok())
            .all(|e| !e.file_name().to_string_lossy().contains("unpackr_tmp")));

        // Valid password -> exact plaintext + BLAKE3 recorded
        let zc_ok = dir.path().join("zc_ok");
        let sum = ExtractionEngine::extract(
            &zc_zip,
            &ExtractionOptions {
                destination: zc_ok.clone(),
                password: Some(password.into()),
                allow_sleep: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(std::fs::read(zc_ok.join("secret.txt")).unwrap(), plain);
        let m = ExtractionManifest::load(&sum.manifest_path).unwrap();
        assert_eq!(
            m.entries["secret.txt"].blake3.as_deref(),
            Some(blake3::hash(&plain).to_hex().as_str())
        );

        // 2. WinZip AES-256 (AE-1 with CRC-32 and AE-2 without CRC-32)
        #[cfg(feature = "zip-aes")]
        {
            for (label, ae_ver, hdr_crc) in [("ae1", 1u16, crc), ("ae2", 2u16, 0u32)] {
                let (ct, _) =
                    winzip_aes256_encrypt_bytes(password.as_bytes(), [0x42u8; 16], &deflated);
                let extra = build_aes_extra(ae_ver, 3, 8);
                let aes_zip = dir.path().join(format!("{}.zip", label));
                write_synthetic_zip_with_extra(
                    &aes_zip,
                    &[SyntheticZipExtraEntry {
                        name: "aes_secret.txt",
                        method: 99,
                        flags: 0x0001,
                        crc32: hdr_crc,
                        compressed: &ct,
                        uncompressed_len: plain.len() as u64,
                        extra: &extra,
                        local_header_offset_override: None,
                    }],
                );

                // Wrong password fails cleanly without leaking password or temp files
                let bad_dest = dir.path().join(format!("{}_bad", label));
                let err = ExtractionEngine::extract(
                    &aes_zip,
                    &ExtractionOptions {
                        destination: bad_dest.clone(),
                        password: Some(wrong_pw.into()),
                        allow_sleep: true,
                        ..Default::default()
                    },
                )
                .unwrap_err();
                assert!(!err.to_string().contains(wrong_pw));
                assert!(!bad_dest.join("aes_secret.txt").exists());

                // Reclaim rejected
                assert!(matches!(
                    ExtractionEngine::extract(
                        &aes_zip,
                        &ExtractionOptions {
                            destination: dir.path().join(format!("{}_rec", label)),
                            reclaim_archive: true,
                            password: Some(password.into()),
                            allow_sleep: true,
                            ..Default::default()
                        },
                    ),
                    Err(ExtractionError::UnsupportedReclaim { .. })
                ));

                // Valid password succeeds and records BLAKE3
                let ok_dest = dir.path().join(format!("{}_ok", label));
                let sum = ExtractionEngine::extract(
                    &aes_zip,
                    &ExtractionOptions {
                        destination: ok_dest.clone(),
                        password: Some(password.into()),
                        allow_sleep: true,
                        ..Default::default()
                    },
                )
                .unwrap();
                assert_eq!(
                    std::fs::read(ok_dest.join("aes_secret.txt")).unwrap(),
                    plain
                );
                let m = ExtractionManifest::load(&sum.manifest_path).unwrap();
                assert_eq!(m.entries["aes_secret.txt"].has_crc32, ae_ver == 1);
                assert_eq!(
                    m.entries["aes_secret.txt"].blake3.as_deref(),
                    Some(blake3::hash(&plain).to_hex().as_str())
                );
            }
        }
    }

    #[cfg(feature = "tar")]
    #[test]
    fn test_tar_variants_extract_verify_and_block_reclaim() {
        let has_tool = |name: &str| {
            std::process::Command::new(name)
                .arg("--version")
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
        };
        if !has_tool("tar") {
            return;
        }
        let dir = TempDir::new().unwrap();
        let src = dir.path().join("src");
        std::fs::create_dir_all(src.join("sub")).unwrap();
        let a = b"tar alpha payload ".repeat(256);
        let b = b"tar beta payload ".repeat(128);
        std::fs::write(src.join("a.bin"), &a).unwrap();
        std::fs::write(src.join("sub/b.txt"), &b).unwrap();

        let mut cases: Vec<(&str, &[&str])> =
            vec![("sample.tar", &["-cf"]), ("sample.tar.gz", &["-czf"])];
        #[cfg(feature = "bzip2")]
        if has_tool("bzip2") {
            cases.push(("sample.tar.bz2", &["-cjf"]));
        }
        if has_tool("xz") {
            cases.push(("sample.tar.xz", &["-cJf"]));
        }
        #[cfg(feature = "zstd")]
        if has_tool("zstd") {
            cases.push(("sample.tar.zst", &["--zstd", "-cf"]));
        }

        for (filename, flags) in cases {
            let arc = dir.path().join(filename);
            let status = std::process::Command::new("tar")
                .args(flags)
                .arg(&arc)
                .arg("-C")
                .arg(&src)
                .args(["a.bin", "sub"])
                .status()
                .unwrap();
            assert!(status.success(), "tar {:?} failed", flags);

            // Reclaim & TailTruncate rejected
            assert!(matches!(
                ExtractionEngine::extract(
                    &arc,
                    &ExtractionOptions {
                        destination: dir.path().join(format!("rec_{}", filename)),
                        reclaim_archive: true,
                        allow_sleep: true,
                        ..Default::default()
                    },
                ),
                Err(ExtractionError::UnsupportedReclaim { .. })
            ));
            assert!(matches!(
                ExtractionEngine::extract(
                    &arc,
                    &ExtractionOptions {
                        destination: dir.path().join(format!("tt_{}", filename)),
                        reclaim_archive: true,
                        reclaim_mode: ReclaimMode::TailTruncate,
                        allow_sleep: true,
                        ..Default::default()
                    },
                ),
                Err(ExtractionError::UnsupportedReclaim { .. })
            ));

            let dest = dir.path().join(format!("out_{}", filename));
            let sum = ExtractionEngine::extract(
                &arc,
                &ExtractionOptions {
                    destination: dest.clone(),
                    allow_sleep: true,
                    ..Default::default()
                },
            )
            .unwrap();
            assert_eq!(sum.extracted_files, 2);
            assert_eq!(std::fs::read(dest.join("a.bin")).unwrap(), a);
            assert_eq!(std::fs::read(dest.join("sub/b.txt")).unwrap(), b);
            let tracker = StateTracker::load_from_file(&sum.manifest_path).unwrap();
            assert!(tracker.verify_extracted_output().is_empty());
            assert_eq!(
                tracker.manifest.entries["a.bin"].blake3.as_deref(),
                Some(blake3::hash(&a).to_hex().as_str())
            );

            // Resume skips already-verified entries cleanly
            let resumed = ExtractionEngine::resume(
                sum.manifest_path.to_str().unwrap(),
                &ResumeOptions {
                    allow_sleep: true,
                    ..Default::default()
                },
            )
            .unwrap();
            assert_eq!(resumed.extracted_files, 2);
        }
    }

    #[cfg(feature = "sevenz")]
    #[test]
    fn test_sevenz_nonsolid_solid_password_and_block_reclaim() {
        let has_7z = std::process::Command::new("7z")
            .arg("-?")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if !has_7z {
            return;
        }
        let dir = TempDir::new().unwrap();
        let src = dir.path().join("src");
        std::fs::create_dir_all(src.join("nested")).unwrap();
        let a = b"sevenz alpha payload ".repeat(512);
        let b = b"sevenz beta payload ".repeat(256);
        std::fs::write(src.join("a.bin"), &a).unwrap();
        std::fs::write(src.join("nested/b.txt"), &b).unwrap();

        let pw = "sz-secret-pass";
        let cases = [
            ("nonsolid.7z", vec!["a", "-ms=off"], None),
            ("solid.7z", vec!["a", "-ms=on"], None),
            ("enc_data.7z", vec!["a", "-p"], Some(pw)),
        ];

        for (name, mut args, pass) in cases {
            let arc = dir.path().join(name);
            let mut cmd = std::process::Command::new("7z");
            if let Some(p) = pass {
                args.pop();
                cmd.args(&args)
                    .arg(format!("-p{}", p))
                    .arg("-mhe=on")
                    .arg(&arc)
                    .arg("-w")
                    .current_dir(&src)
                    .args(["a.bin", "nested"]);
            } else {
                cmd.args(&args)
                    .arg(&arc)
                    .current_dir(&src)
                    .args(["a.bin", "nested"]);
            }
            let out = cmd.output().unwrap();
            assert!(
                out.status.success(),
                "7z {} failed: {}",
                name,
                String::from_utf8_lossy(&out.stderr)
            );

            // Reclaim rejected
            assert!(matches!(
                ExtractionEngine::extract(
                    &arc,
                    &ExtractionOptions {
                        destination: dir.path().join(format!("rec_{}", name)),
                        reclaim_archive: true,
                        password: pass.map(str::to_string),
                        allow_sleep: true,
                        ..Default::default()
                    },
                ),
                Err(ExtractionError::UnsupportedReclaim { .. })
            ));

            if pass.is_some() {
                let wrong = "wrong-7z-pw";
                let err = ExtractionEngine::extract(
                    &arc,
                    &ExtractionOptions {
                        destination: dir.path().join(format!("bad_{}", name)),
                        password: Some(wrong.into()),
                        allow_sleep: true,
                        ..Default::default()
                    },
                )
                .unwrap_err();
                assert!(!err.to_string().contains(wrong));
            }

            let dest = dir.path().join(format!("out_{}", name));
            let sum = ExtractionEngine::extract(
                &arc,
                &ExtractionOptions {
                    destination: dest.clone(),
                    password: pass.map(str::to_string),
                    allow_sleep: true,
                    ..Default::default()
                },
            )
            .unwrap();
            assert_eq!(sum.extracted_files, 2);
            assert_eq!(std::fs::read(dest.join("a.bin")).unwrap(), a);
            assert_eq!(std::fs::read(dest.join("nested/b.txt")).unwrap(), b);
            let tracker = StateTracker::load_from_file(&sum.manifest_path).unwrap();
            assert!(tracker.verify_extracted_output().is_empty());
        }
    }

    #[cfg(feature = "rar")]
    #[test]
    fn test_rar5_mid_entry_stream_reclaim_m0_and_m3() {
        if !has_rar_cli() {
            return;
        }
        let dir = TempDir::new().unwrap();
        let make_data = |len: usize, seed: u64| -> Vec<u8> {
            let mut out = Vec::with_capacity(len);
            let mut x = seed;
            for _ in 0..len {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                out.push((x >> 24) as u8);
            }
            out
        };
        let payload = make_data(2 * 1024 * 1024, 0xCAFE_BABE_1234_5678);
        std::fs::write(dir.path().join("big.bin"), &payload).unwrap();

        for method in ["-m0", "-m3"] {
            let arc = dir.path().join(format!("stream_{}.rar", &method[1..]));
            run_rar(
                dir.path(),
                &[
                    "a",
                    "-ma5",
                    "-s-",
                    method,
                    arc.file_name().unwrap().to_str().unwrap(),
                    "big.bin",
                ],
            );
            let insp = ArchiveInspector::inspect(&arc).unwrap();
            assert!(
                insp.stream_reclaim_supported,
                "expected stream_reclaim_supported for non-solid RAR5 {}",
                method
            );
            let initial_phys = get_physical_allocated_bytes(&arc).unwrap();
            let dest = dir.path().join(format!("out_{}", &method[1..]));
            let sum = ExtractionEngine::extract(
                &arc,
                &ExtractionOptions {
                    destination: dest.clone(),
                    reclaim_archive: true,
                    stream_reclaim: true,
                    stream_reclaim_interval_bytes: 256 * 1024,
                    allow_sleep: true,
                    ..Default::default()
                },
            )
            .unwrap();
            assert_eq!(sum.extracted_files, 1);
            assert!(sum.reclaimed_archive_bytes > 0);
            assert_eq!(std::fs::read(dest.join("big.bin")).unwrap(), payload);
            let after_phys = get_physical_allocated_bytes(&arc).unwrap();
            #[cfg(any(windows, target_os = "linux"))]
            assert!(
                after_phys < initial_phys / 2,
                "RAR5 {} physical bytes ({}) should shrink well below initial ({})",
                method,
                after_phys,
                initial_phys
            );
            let m = ExtractionManifest::load(&sum.manifest_path).unwrap();
            assert_eq!(m.entries["big.bin"].state, EntryState::Reclaimed);
            assert!(m.entries["big.bin"].last_punched_offset.is_some());
        }
    }

    #[test]
    fn test_selective_include_exclude_and_safety_guards() {
        let dir = TempDir::new().unwrap();
        let zip_path = dir.path().join("sel.zip");
        let a = b"keep rs";
        let b = b"drop test rs";
        let c = b"drop log";
        write_synthetic_zip(
            &zip_path,
            &[
                SyntheticZipEntry {
                    name: "src/main.rs",
                    method: 0,
                    flags: 0,
                    compressed: a,
                    uncompressed: a,
                },
                SyntheticZipEntry {
                    name: "src/main_test.rs",
                    method: 0,
                    flags: 0,
                    compressed: b,
                    uncompressed: b,
                },
                SyntheticZipEntry {
                    name: "empty_dir/",
                    method: 0,
                    flags: 0,
                    compressed: &[],
                    uncompressed: &[],
                },
                SyntheticZipEntry {
                    name: "logs/app.log",
                    method: 0,
                    flags: 0,
                    compressed: c,
                    uncompressed: c,
                },
            ],
        );

        // Invalid glob fails cleanly
        assert!(matches!(
            ExtractionEngine::extract(
                &zip_path,
                &ExtractionOptions {
                    destination: dir.path().join("bad_glob"),
                    include_patterns: vec!["[unclosed".into()],
                    allow_sleep: true,
                    ..Default::default()
                },
            ),
            Err(ExtractionError::InvalidPattern(_))
        ));

        // Refuse reclaim_archive when filters are active
        let rec_dest = dir.path().join("rec_flt");
        assert!(matches!(
            ExtractionEngine::extract(
                &zip_path,
                &ExtractionOptions {
                    destination: rec_dest.clone(),
                    reclaim_archive: true,
                    include_patterns: vec!["**/*.rs".into()],
                    allow_sleep: true,
                    ..Default::default()
                },
            ),
            Err(ExtractionError::UnsupportedReclaim { .. })
        ));
        assert!(!rec_dest.exists());

        // Exclude always wins over include; no unneeded empty dirs created; archive NOT deleted!
        let dest = dir.path().join("sel_out");
        let sum = ExtractionEngine::extract(
            &zip_path,
            &ExtractionOptions {
                destination: dest.clone(),
                include_patterns: vec!["**/*.rs".into()],
                exclude_patterns: vec!["*_test.rs".into()],
                delete_archive_after_verify: true,
                allow_sleep: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(sum.extracted_files, 1);
        assert_eq!(sum.filtered_out_entries, 3);
        assert_eq!(sum.skipped_files, 3);
        assert!(!sum.archive_deleted);
        assert!(zip_path.exists());
        assert_eq!(std::fs::read(dest.join("src/main.rs")).unwrap(), a);
        assert!(!dest.join("src/main_test.rs").exists());
        assert!(!dest.join("empty_dir").exists());
        assert!(!dest.join("logs").exists());
    }

    #[test]
    fn test_dry_run_makes_zero_writes_and_checks_security_and_collisions() {
        let dir = TempDir::new().unwrap();
        let zip_path = dir.path().join("dry.zip");
        let data = b"dry run payload";
        write_synthetic_zip(
            &zip_path,
            &[
                SyntheticZipEntry {
                    name: "keep.txt",
                    method: 0,
                    flags: 0,
                    compressed: data,
                    uncompressed: data,
                },
                SyntheticZipEntry {
                    name: "skip.log",
                    method: 0,
                    flags: 0,
                    compressed: data,
                    uncompressed: data,
                },
            ],
        );

        let dest = dir.path().join("nonexistent_dest");
        let orig_bytes = std::fs::read(&zip_path).unwrap();
        let sum = ExtractionEngine::extract(
            &zip_path,
            &ExtractionOptions {
                destination: dest.clone(),
                dry_run: true,
                include_patterns: vec!["*.txt".into()],
                allow_sleep: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(sum.dry_run);
        assert_eq!(sum.extracted_files, 1);
        assert_eq!(sum.filtered_out_entries, 1);
        assert_eq!(sum.skipped_files, 1);
        assert_eq!(sum.total_uncompressed_bytes, data.len() as u64);
        assert!(!dest.exists(), "dry-run must NOT create destination dir");
        assert_eq!(std::fs::read(&zip_path).unwrap(), orig_bytes);

        // Collision check against pre-existing destination file
        let existing_dest = dir.path().join("existing_dest");
        std::fs::create_dir_all(&existing_dest).unwrap();
        std::fs::write(existing_dest.join("keep.txt"), b"existing").unwrap();
        assert!(matches!(
            ExtractionEngine::extract(
                &zip_path,
                &ExtractionOptions {
                    destination: existing_dest.clone(),
                    dry_run: true,
                    collision_policy: CollisionPolicy::Fail,
                    allow_sleep: true,
                    ..Default::default()
                },
            ),
            Err(ExtractionError::DestinationCollision { .. })
        ));
        assert!(!existing_dest.join(".unpackr").exists());

        // Path traversal check caught in dry-run without writing
        let evil_zip = dir.path().join("evil.zip");
        write_synthetic_zip(
            &evil_zip,
            &[SyntheticZipEntry {
                name: "../escape.txt",
                method: 0,
                flags: 0,
                compressed: data,
                uncompressed: data,
            }],
        );
        let evil_dest = dir.path().join("evil_dest");
        assert!(matches!(
            ExtractionEngine::extract(
                &evil_zip,
                &ExtractionOptions {
                    destination: evil_dest.clone(),
                    dry_run: true,
                    allow_sleep: true,
                    ..Default::default()
                },
            ),
            Err(ExtractionError::Security { .. })
        ));
        assert!(!evil_dest.exists());
    }
}
