use crc32fast::Hasher;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use crate::archive::{
    ArchiveEntryMetadata, CompressionMethod, ZipDecryptor, ZipEncryptionInfo, ZipEntryMetadata,
    ZipInspector,
};
use crate::extraction::collision::CollisionPolicy;
use crate::extraction::decoder::create_decoder;
use crate::extraction::error::ExtractionError;
use crate::extraction::sparse_writer::SparseWriter;
use crate::reclamation::puncher::{compute_inward_reclaim_range, merge_byte_range};
use crate::reclamation::{get_free_disk_bytes, ArchiveHolePuncher, ReclamationError};
use crate::security::{
    apply_safe_permissions, check_forbidden_device_type, check_symlink_traversal,
    resolve_safe_dest, sanitize_entry_path, validate_symlink_target,
};

pub const DEFAULT_STREAM_RECLAIM_INTERVAL_BYTES: u64 = 32 * 1024 * 1024; // 32 MiB
pub const DEFAULT_STREAM_SAFETY_MARGIN_BYTES: u64 = 1024 * 1024; // 1 MiB
pub const DEFAULT_IO_BUFFER_BYTES: usize = 4 * 1024 * 1024; // 4 MiB
pub const MIN_IO_BUFFER_BYTES: usize = 64 * 1024; // 64 KiB
pub const MAX_IO_BUFFER_BYTES: usize = 64 * 1024 * 1024; // 64 MiB
const GUARDRAIL_CHECK_INTERVAL_BYTES: u64 = 16 * 1024 * 1024; // 16 MiB

/// Clamps caller-configured I/O buffer size to a safe bounded range `[64 KiB, 64 MiB]`.
pub fn clamp_io_buffer_bytes(bytes: usize) -> usize {
    bytes.clamp(MIN_IO_BUFFER_BYTES, MAX_IO_BUFFER_BYTES)
}

/// Parses `MemAvailable:` (in kB) from `/proc/meminfo` contents into bytes.
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn parse_proc_meminfo_available(contents: &str) -> Option<u64> {
    for line in contents.lines() {
        if let Some(rest) = line.strip_prefix("MemAvailable:") {
            let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
            return kb.checked_mul(1024);
        }
    }
    None
}

/// Probes the OS for currently available RAM in bytes, if supported.
pub fn available_ram_bytes() -> Option<u64> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let contents = std::fs::read_to_string("/proc/meminfo").ok()?;
        parse_proc_meminfo_available(&contents)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        None
    }
}

/// Cached live probe of available RAM (refreshed at most once every 2 seconds)
/// so high-frequency small-file extraction does not read `/proc/meminfo` per entry.
pub fn cached_available_ram_bytes() -> Option<u64> {
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};

    const TTL: Duration = Duration::from_secs(2);
    type RamProbeCache = Mutex<Option<(Instant, Option<u64>)>>;
    static CACHE: OnceLock<RamProbeCache> = OnceLock::new();

    let cache = CACHE.get_or_init(|| Mutex::new(None));
    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    if let Some((ts, val)) = *guard {
        if now.duration_since(ts) < TTL {
            return val;
        }
    }
    let val = available_ram_bytes();
    *guard = Some((now, val));
    val
}

/// Computes an adaptive I/O buffer size based on the caller-configured baseline,
/// optional available RAM, and the entry's compressed size.
///
/// - Under tight RAM (`< 256 MiB`), caps at `1 MiB`; (`< 512 MiB`), caps at `2 MiB`.
/// - For large sequential reads when RAM allows (`>= 2 GiB` or unknown), scales up to
///   `8 MiB` (for entries `>= 64 MiB`) or `16 MiB` (for entries `>= 256 MiB`).
/// - Always clamps the result to `[MIN_IO_BUFFER_BYTES, MAX_IO_BUFFER_BYTES]`.
pub fn adaptive_io_buffer_bytes(
    configured: usize,
    available_ram_bytes: Option<u64>,
    entry_compressed_size: u64,
) -> usize {
    let mut size = clamp_io_buffer_bytes(configured);

    // Scale up for large sequential entries if we are at or above the default baseline.
    if size >= DEFAULT_IO_BUFFER_BYTES {
        let ram_allows_large = available_ram_bytes.is_none_or(|r| r >= 2 * 1024 * 1024 * 1024);
        if ram_allows_large {
            if entry_compressed_size >= 256 * 1024 * 1024 {
                size = size.max(16 * 1024 * 1024);
            } else if entry_compressed_size >= 64 * 1024 * 1024 {
                size = size.max(8 * 1024 * 1024);
            }
        }
    }

    // Scale down under tight RAM pressure.
    if let Some(avail) = available_ram_bytes {
        if avail < 256 * 1024 * 1024 {
            size = size.min(1024 * 1024);
        } else if avail < 512 * 1024 * 1024 {
            size = size.min(2 * 1024 * 1024);
        }
    }

    clamp_io_buffer_bytes(size)
}

/// Reusable scratch buffer pair for streaming decompression across entries.
/// Avoids reallocating and zero-filling multi-megabyte buffers on every file.
pub struct IoBufferPool {
    pub in_buf: Vec<u8>,
    pub out_buf: Vec<u8>,
    max_bytes: usize,
}

impl IoBufferPool {
    pub fn new(initial_bytes: usize) -> Self {
        Self::new_capped(initial_bytes, MAX_IO_BUFFER_BYTES)
    }

    /// Creates a pool whose buffers never grow beyond `max_bytes` (clamped to safe bounds).
    pub fn new_capped(initial_bytes: usize, max_bytes: usize) -> Self {
        let cap = clamp_io_buffer_bytes(max_bytes);
        let sz = clamp_io_buffer_bytes(initial_bytes).min(cap);
        Self {
            in_buf: vec![0u8; sz],
            out_buf: vec![0u8; sz],
            max_bytes: cap,
        }
    }

    /// Ensures both buffers have length `>= target_bytes` (clamped to safe bounds and `max_bytes`).
    pub fn ensure_size(&mut self, target_bytes: usize) {
        let sz = clamp_io_buffer_bytes(target_bytes).min(self.max_bytes);
        if self.in_buf.len() < sz {
            self.in_buf.resize(sz, 0);
        }
        if self.out_buf.len() < sz {
            self.out_buf.resize(sz, 0);
        }
    }

    /// Returns mutable slices of length `clamped_size` (capped at `max_bytes`) for a single entry.
    pub fn slices_mut(&mut self, requested_bytes: usize) -> (&mut [u8], &mut [u8]) {
        let sz = clamp_io_buffer_bytes(requested_bytes).min(self.max_bytes);
        self.ensure_size(sz);
        (&mut self.in_buf[..sz], &mut self.out_buf[..sz])
    }
}

impl Default for IoBufferPool {
    fn default() -> Self {
        Self::new(DEFAULT_IO_BUFFER_BYTES)
    }
}

pub struct PunchRequest {
    start: u64,
    end: u64,
    safe_entry_start: u64,
    safe_entry_end: u64,
}

/// Decoupled background hole-punch worker backed by a bounded channel (`sync_channel(4)`).
/// Keeps decompression streaming concurrently while `FSCTL_SET_ZERO_DATA` / `fallocate` runs.
pub struct AsyncPunchWorker {
    tx: Option<SyncSender<PunchRequest>>,
    join_handle: Option<JoinHandle<ArchiveHolePuncher>>,
    block_size: u64,
    punched_bytes: Arc<AtomicU64>,
    last_confirmed_cursor: Arc<AtomicU64>,
    reclaimed_ranges: Arc<Mutex<Vec<(u64, u64)>>>,
    unsupported_fs: Arc<AtomicBool>,
    error: Arc<Mutex<Option<String>>>,
}

impl AsyncPunchWorker {
    pub fn spawn(mut puncher: ArchiveHolePuncher, initial_cursor: u64) -> Self {
        let block_size = puncher.block_size();
        let (tx, rx) = mpsc::sync_channel::<PunchRequest>(4);
        let punched_bytes = Arc::new(AtomicU64::new(0));
        let last_confirmed_cursor = Arc::new(AtomicU64::new(initial_cursor));
        let reclaimed_ranges = Arc::new(Mutex::new(Vec::new()));
        let unsupported_fs = Arc::new(AtomicBool::new(false));
        let error = Arc::new(Mutex::new(None));

        let punched_bg = Arc::clone(&punched_bytes);
        let cursor_bg = Arc::clone(&last_confirmed_cursor);
        let ranges_bg = Arc::clone(&reclaimed_ranges);
        let unsupported_bg = Arc::clone(&unsupported_fs);
        let error_bg = Arc::clone(&error);

        let handle = std::thread::Builder::new()
            .name("unpackr-punch".to_string())
            .spawn(move || {
                while let Ok(req) = rx.recv() {
                    if unsupported_bg.load(Ordering::Relaxed) {
                        continue;
                    }
                    if let Ok(guard) = error_bg.lock() {
                        if guard.is_some() {
                            continue;
                        }
                    }
                    match puncher.punch_range_bounded(
                        req.start,
                        req.end,
                        req.safe_entry_start,
                        req.safe_entry_end,
                    ) {
                        Ok((punched, next_cursor)) => {
                            if punched > 0 {
                                punched_bg.fetch_add(punched, Ordering::Relaxed);
                                cursor_bg.store(next_cursor, Ordering::Relaxed);
                                if let Ok(mut rg) = ranges_bg.lock() {
                                    merge_byte_range(
                                        &mut rg,
                                        next_cursor.saturating_sub(punched),
                                        next_cursor,
                                    );
                                }
                            }
                        }
                        Err(ReclamationError::UnsupportedFilesystem) => {
                            unsupported_bg.store(true, Ordering::Relaxed);
                        }
                        Err(e) => {
                            if let Ok(mut guard) = error_bg.lock() {
                                if guard.is_none() {
                                    *guard = Some(e.to_string());
                                }
                            }
                        }
                    }
                }
                puncher
            })
            .expect("failed to spawn unpackr punch worker thread");

        Self {
            tx: Some(tx),
            join_handle: Some(handle),
            block_size,
            punched_bytes,
            last_confirmed_cursor,
            reclaimed_ranges,
            unsupported_fs,
            error,
        }
    }

    pub fn block_size(&self) -> u64 {
        self.block_size
    }

    pub fn punched_bytes(&self) -> u64 {
        self.punched_bytes.load(Ordering::Relaxed)
    }

    pub fn last_confirmed_cursor(&self) -> u64 {
        self.last_confirmed_cursor.load(Ordering::Relaxed)
    }

    pub fn reclaimed_ranges_snapshot(&self) -> Vec<(u64, u64)> {
        self.reclaimed_ranges
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn unsupported_fs(&self) -> bool {
        self.unsupported_fs.load(Ordering::Relaxed)
    }

    pub fn take_error(&self) -> Option<String> {
        self.error.lock().ok().and_then(|mut g| g.take())
    }

    pub fn enqueue(&self, req: PunchRequest) -> Result<(), String> {
        if let Some(err) = self.take_error() {
            return Err(err);
        }
        if let Some(tx) = &self.tx {
            tx.send(req)
                .map_err(|_| "Background punch worker terminated unexpectedly".to_string())?;
        }
        Ok(())
    }

    /// Drops the channel and joins the background worker thread before returning the puncher.
    /// Guarantees no in-flight hole punch overlaps with tail-punching or the next entry.
    pub fn finish(mut self) -> (ArchiveHolePuncher, u64, u64, Option<String>) {
        drop(self.tx.take());
        let puncher = self
            .join_handle
            .take()
            .expect("punch worker handle present")
            .join()
            .expect("punch worker thread panicked");
        let punched = self.punched_bytes.load(Ordering::Relaxed);
        let cursor = self.last_confirmed_cursor.load(Ordering::Relaxed);
        let err = self.take_error();
        (puncher, punched, cursor, err)
    }
}

/// Callback invoked during streaming extraction with:
/// `(bytes_written, bytes_punched_this_entry, confirmed_consumed_offset, is_paused, reclaimed_ranges)`.
pub type StreamProgressCallback<'a> = &'a mut dyn FnMut(u64, u64, u64, bool, &[(u64, u64)]);

/// Optional context for mid-entry progressive hole punching and hard free-space guardrails.
pub struct StreamReclaimContext<'a> {
    pub puncher: Option<&'a mut ArchiveHolePuncher>,
    pub async_puncher: Option<&'a mut AsyncPunchWorker>,
    pub stream_reclaim: bool,
    pub punch_interval_bytes: u64,
    pub safety_margin_bytes: u64,
    pub io_buffer_bytes: usize,
    pub min_free_bytes: Option<u64>,
    pub max_disk_overhead: Option<u64>,
    pub free_check_path: &'a Path,
    pub archive_free_check_path: Option<&'a Path>,
    pub initial_free_bytes: Option<u64>,
    pub initial_archive_free_bytes: Option<u64>,
    pub cancel_token: Option<&'a Arc<AtomicBool>>,
    pub pause_token: Option<&'a Arc<AtomicBool>>,
    pub next_punch_cursor: u64,
    pub punched_this_entry: u64,
    pub on_stream_progress: Option<StreamProgressCallback<'a>>,
}

/// Checks configured hard free-space floor and max net disk growth caps.
/// Fails closed if a cap is configured and free-space cannot be queried.
pub fn check_disk_space_guardrails(
    dest_path: &Path,
    archive_path: Option<&Path>,
    min_free_bytes: Option<u64>,
    max_disk_overhead: Option<u64>,
    initial_dest_free: Option<u64>,
    initial_archive_free: Option<u64>,
) -> Result<(), ExtractionError> {
    if min_free_bytes.is_none() && max_disk_overhead.is_none() {
        return Ok(());
    }

    let check_one =
        |path: &Path, initial_free: Option<u64>, label: &str| -> Result<(), ExtractionError> {
            let avail =
                get_free_disk_bytes(path).map_err(|e| ExtractionError::InsufficientDiskSpace {
                    available: 0,
                    required: min_free_bytes.unwrap_or(0),
                    reason: format!(
                        "Failed to query free disk space on {} ({:?}): {}",
                        label, path, e
                    ),
                })?;

            if let Some(floor) = min_free_bytes {
                if avail < floor {
                    return Err(ExtractionError::InsufficientDiskSpace {
                        available: avail,
                        required: floor,
                        reason: format!("Free space on {} fell below hard safety floor", label),
                    });
                }
            }

            if let (Some(max_overhead), Some(initial)) = (max_disk_overhead, initial_free) {
                let growth = initial.saturating_sub(avail);
                if growth > max_overhead {
                    return Err(ExtractionError::InsufficientDiskSpace {
                        available: avail,
                        required: max_overhead,
                        reason: format!(
                            "Net disk growth on {} ({} B) exceeded max overhead budget",
                            label, growth
                        ),
                    });
                }
            }

            Ok(())
        };

    check_one(dest_path, initial_dest_free, "destination volume")?;
    if let Some(ap) = archive_path {
        check_one(ap, initial_archive_free, "archive volume")?;
    }

    Ok(())
}

/// Returns the tiered maximum allowed compression ratio for an entry size.
/// Preserves compatibility with small, legitimately compressible files (<= 10 MiB)
/// while enforcing `max_compression_ratio` strictly on larger payloads.
pub fn effective_max_compression_ratio(uncompressed_size: u64, max_compression_ratio: f64) -> f64 {
    if uncompressed_size <= 10 * 1024 * 1024 {
        max_compression_ratio.max(1500.0)
    } else {
        max_compression_ratio
    }
}

/// Builds the temporary filename used for atomic extraction and resume cleanup.
fn temp_file_path_for(resolved_target: &Path, entry_index: usize, is_symlink: bool) -> PathBuf {
    let label = if is_symlink { "symlink" } else { "file" };
    let temp_filename = if is_symlink {
        format!(
            ".{}.unpackr_tmp_symlink_{}",
            resolved_target
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| label.to_string()),
            entry_index
        )
    } else {
        format!(
            ".{}.unpackr_tmp_{}",
            resolved_target
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| label.to_string()),
            entry_index
        )
    };
    resolved_target
        .parent()
        .unwrap_or_else(|| Path::new(""))
        .join(temp_filename)
}

/// Validates a symlink target path against `dest_root` and atomically creates the symlink.
/// Matches ZIP's exact symlink security guarantees.
pub fn create_safe_symlink(
    dest_root: &Path,
    entry: &ArchiveEntryMetadata,
    resolved_target: PathBuf,
    target_bytes: &[u8],
) -> Result<PathBuf, ExtractionError> {
    if target_bytes.len() > 4096 {
        return Err(ExtractionError::Archive(format!(
            "Symlink target path too long ({} bytes) for entry '{}'",
            target_bytes.len(),
            entry.name
        )));
    }

    let target_str = std::str::from_utf8(target_bytes).map_err(|_| {
        ExtractionError::Archive(format!(
            "Symlink target for entry '{}' is not valid UTF-8",
            entry.name
        ))
    })?;

    let symlink_dir = resolved_target.parent().unwrap_or(dest_root);
    validate_symlink_target(dest_root, symlink_dir, target_str).map_err(|e| {
        ExtractionError::Security {
            entry: entry.name.clone(),
            source: e,
        }
    })?;

    #[cfg(unix)]
    {
        let temp_path = temp_file_path_for(&resolved_target, entry.index, true);
        let _ = fs::remove_file(&temp_path);
        std::os::unix::fs::symlink(target_str, &temp_path).map_err(|e| ExtractionError::Io {
            entry: entry.name.clone(),
            source: e,
        })?;
        fs::rename(&temp_path, &resolved_target).map_err(|e| {
            let _ = fs::remove_file(&temp_path);
            ExtractionError::Io {
                entry: entry.name.clone(),
                source: e,
            }
        })?;
        Ok(resolved_target)
    }

    #[cfg(not(unix))]
    {
        let _ = resolved_target;
        Err(ExtractionError::Archive(
            "Symlink creation is not supported on this platform".to_string(),
        ))
    }
}

/// Owned guardrails and runtime tokens enforced live by [`SafeEntrySink`].
#[derive(Clone)]
pub struct EntrySinkLimits {
    pub max_compression_ratio: f64,
    pub max_file_size: Option<u64>,
    pub remaining_total_bytes: Option<u64>,
    pub enable_sparse: bool,
    pub free_check_path: PathBuf,
    pub archive_free_check_path: Option<PathBuf>,
    pub min_free_bytes: Option<u64>,
    pub max_disk_overhead: Option<u64>,
    pub initial_free_bytes: Option<u64>,
    pub initial_archive_free_bytes: Option<u64>,
    pub cancel_token: Option<Arc<AtomicBool>>,
    pub pause_token: Option<Arc<AtomicBool>>,
}

/// Metadata returned after [`SafeEntrySinkHandle::finalize`] fsyncs and atomically renames a file.
#[derive(Debug, Clone)]
pub struct FinalizedEntry {
    pub path: PathBuf,
    pub uncompressed_bytes: u64,
    pub sparse_bytes_saved: u64,
    pub crc32: u32,
    pub blake3_hex: String,
}

/// Outcome of validating and preparing an archive entry before streaming payload bytes.
pub enum PreparedEntry {
    Directory {
        path: PathBuf,
    },
    Skipped {
        path: PathBuf,
    },
    Symlink {
        target_path: PathBuf,
    },
    File {
        sink: SafeEntrySink,
        handle: SafeEntrySinkHandle,
    },
}

struct SafeEntrySinkInner {
    entry_name: String,
    expected_size: u64,
    compressed_size: u64,
    has_crc32: bool,
    expected_crc32: u32,
    external_attributes: u32,
    resolved_target: PathBuf,
    temp_path: Option<PathBuf>,
    sparse_writer: Option<SparseWriter>,
    crc_hasher: Option<Hasher>,
    blake3_hasher: Option<blake3::Hasher>,
    bytes_written: u64,
    last_guardrail_check: u64,
    limits: EntrySinkLimits,
    committed: bool,
    error: Option<ExtractionError>,
}

impl SafeEntrySinkInner {
    fn cleanup_temp(&mut self) {
        self.sparse_writer.take();
        if !self.committed {
            if let Some(path) = self.temp_path.take() {
                let _ = fs::remove_file(&path);
            }
            self.committed = true;
        }
    }
}

impl Drop for SafeEntrySinkInner {
    fn drop(&mut self) {
        if !self.committed {
            self.sparse_writer.take();
            if let Some(path) = self.temp_path.take() {
                let _ = fs::remove_file(&path);
            }
        }
    }
}

/// Reusable `'static` streaming-write sink for externally decoded entries (e.g. RAR4/RAR5).
///
/// Enforces live decompression bomb ratio, max single-file size, max remaining total size,
/// disk-space guardrails, pause/cancel tokens, sparse zero-run writing, CRC-32 (when present),
/// and BLAKE3 hashing into a temporary file finalized atomically via [`SafeEntrySinkHandle`].
pub struct SafeEntrySink {
    inner: Arc<Mutex<SafeEntrySinkInner>>,
    live_bytes: Arc<AtomicU64>,
}

/// Controller handle paired with a [`SafeEntrySink`] for finalization or error cleanup.
pub struct SafeEntrySinkHandle {
    inner: Arc<Mutex<SafeEntrySinkInner>>,
    live_bytes: Arc<AtomicU64>,
}

impl SafeEntrySinkHandle {
    /// Returns bytes written so far to this entry's temporary file.
    pub fn bytes_written(&self) -> u64 {
        self.live_bytes.load(Ordering::Relaxed)
    }

    /// Finalizes verification (size, CRC-32 when present), computes BLAKE3, flushes and
    /// fsyncs the temp file, applies sanitized permissions, and atomically renames it into place.
    pub fn finalize(self) -> Result<FinalizedEntry, ExtractionError> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| ExtractionError::Archive("Entry sink lock poisoned".to_string()))?;

        if let Some(err) = inner.error.take() {
            inner.cleanup_temp();
            return Err(err);
        }

        if inner.bytes_written != inner.expected_size {
            let err = ExtractionError::SizeMismatch {
                entry: inner.entry_name.clone(),
                expected: inner.expected_size,
                actual: inner.bytes_written,
            };
            inner.cleanup_temp();
            return Err(err);
        }

        let computed_crc = inner.crc_hasher.take().map(|h| h.finalize()).unwrap_or(0);
        if inner.has_crc32 && computed_crc != inner.expected_crc32 {
            let err = ExtractionError::CrcMismatch {
                entry: inner.entry_name.clone(),
                expected: inner.expected_crc32,
                actual: computed_crc,
            };
            inner.cleanup_temp();
            return Err(err);
        }

        let blake3_hex = inner
            .blake3_hasher
            .take()
            .map(|h| h.finalize().to_hex().to_string())
            .unwrap_or_default();

        let sparse_writer = match inner.sparse_writer.take() {
            Some(sw) => sw,
            None => {
                inner.cleanup_temp();
                return Err(ExtractionError::Archive(format!(
                    "Entry sink for '{}' was already finalized",
                    inner.entry_name
                )));
            }
        };

        let sparse_saved = match sparse_writer.finish(inner.expected_size) {
            Ok(saved) => saved,
            Err(e) => {
                let err = ExtractionError::Io {
                    entry: inner.entry_name.clone(),
                    source: e,
                };
                inner.cleanup_temp();
                return Err(err);
            }
        };

        let temp_path = match inner.temp_path.clone() {
            Some(p) => p,
            None => {
                return Err(ExtractionError::Archive(format!(
                    "Temp path missing for entry '{}'",
                    inner.entry_name
                )));
            }
        };

        // Full metadata + data fsync before applying read-only permissions or renaming.
        // On Windows, FlushFileBuffers (sync_all) requires write access.
        if let Err(e) = open_for_sync(&temp_path).and_then(|f| f.sync_all()) {
            let err = ExtractionError::Io {
                entry: inner.entry_name.clone(),
                source: e,
            };
            inner.cleanup_temp();
            return Err(err);
        }

        let _ = apply_safe_permissions(&temp_path, inner.external_attributes, false);

        if let Err(e) = fs::rename(&temp_path, &inner.resolved_target) {
            let err = ExtractionError::Io {
                entry: inner.entry_name.clone(),
                source: e,
            };
            inner.cleanup_temp();
            return Err(err);
        }

        inner.committed = true;
        inner.temp_path = None;

        Ok(FinalizedEntry {
            path: inner.resolved_target.clone(),
            uncompressed_bytes: inner.bytes_written,
            sparse_bytes_saved: sparse_saved,
            crc32: computed_crc,
            blake3_hex,
        })
    }

    /// Removes the temporary file if uncommitted and returns any recorded sink error.
    pub fn cleanup_on_error(self) -> Option<ExtractionError> {
        let mut inner = self.inner.lock().ok()?;
        let err = inner.error.take();
        inner.cleanup_temp();
        err
    }
}

impl Write for SafeEntrySink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| std::io::Error::other("Entry sink lock poisoned"))?;

        if let Some(ref existing) = inner.error {
            return Err(std::io::Error::other(existing.to_string()));
        }

        if let Some(ref cancel) = inner.limits.cancel_token {
            if cancel.load(Ordering::Relaxed) {
                let err = ExtractionError::Archive("Extraction cancelled by user".to_string());
                let io_err = std::io::Error::new(std::io::ErrorKind::Interrupted, err.to_string());
                inner.error = Some(err);
                return Err(io_err);
            }
        }

        if let Some(ref pause) = inner.limits.pause_token {
            while pause.load(Ordering::Relaxed) {
                if let Some(ref cancel) = inner.limits.cancel_token {
                    if cancel.load(Ordering::Relaxed) {
                        let err =
                            ExtractionError::Archive("Extraction cancelled by user".to_string());
                        let io_err =
                            std::io::Error::new(std::io::ErrorKind::Interrupted, err.to_string());
                        inner.error = Some(err);
                        return Err(io_err);
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
        }

        if buf.is_empty() {
            return Ok(0);
        }

        let next_total = match inner.bytes_written.checked_add(buf.len() as u64) {
            Some(v) => v,
            None => {
                let err = ExtractionError::SizeMismatch {
                    entry: inner.entry_name.clone(),
                    expected: inner.expected_size,
                    actual: u64::MAX,
                };
                let io_err = std::io::Error::new(std::io::ErrorKind::InvalidData, err.to_string());
                inner.error = Some(err);
                return Err(io_err);
            }
        };

        if next_total > inner.expected_size {
            let err = ExtractionError::SizeMismatch {
                entry: inner.entry_name.clone(),
                expected: inner.expected_size,
                actual: next_total,
            };
            let io_err = std::io::Error::new(std::io::ErrorKind::InvalidData, err.to_string());
            inner.error = Some(err);
            return Err(io_err);
        }

        if let Some(max_file) = inner.limits.max_file_size {
            if next_total > max_file {
                let err = ExtractionError::ResourceLimitExceeded(format!(
                    "Entry '{}' exceeded max file size limit of {} bytes while extracting",
                    inner.entry_name, max_file
                ));
                let io_err = std::io::Error::new(std::io::ErrorKind::InvalidData, err.to_string());
                inner.error = Some(err);
                return Err(io_err);
            }
        }

        if let Some(rem_total) = inner.limits.remaining_total_bytes {
            if next_total > rem_total {
                let err = ExtractionError::ResourceLimitExceeded(format!(
                    "Entry '{}' exceeded configured total extraction size limit while extracting",
                    inner.entry_name
                ));
                let io_err = std::io::Error::new(std::io::ErrorKind::InvalidData, err.to_string());
                inner.error = Some(err);
                return Err(io_err);
            }
        }

        if inner.compressed_size > 0 && inner.limits.max_compression_ratio > 0.0 {
            let ratio = next_total as f64 / inner.compressed_size as f64;
            let limit =
                effective_max_compression_ratio(next_total, inner.limits.max_compression_ratio);
            if ratio > limit {
                let err = ExtractionError::SuspiciousCompressionRatio {
                    entry: inner.entry_name.clone(),
                    ratio,
                    limit,
                };
                let io_err = std::io::Error::new(std::io::ErrorKind::InvalidData, err.to_string());
                inner.error = Some(err);
                return Err(io_err);
            }
        }

        if let Some(ref mut sw) = inner.sparse_writer {
            if let Err(e) = sw.write_chunk(buf) {
                let msg = e.to_string();
                inner.error = Some(ExtractionError::Io {
                    entry: inner.entry_name.clone(),
                    source: e,
                });
                return Err(std::io::Error::other(msg));
            }
        } else {
            return Err(std::io::Error::other("Entry sink writer is closed"));
        }

        if let Some(ref mut crc) = inner.crc_hasher {
            crc.update(buf);
        }
        if let Some(ref mut b3) = inner.blake3_hasher {
            b3.update(buf);
        }

        inner.bytes_written = next_total;
        self.live_bytes.store(next_total, Ordering::Relaxed);

        if next_total.saturating_sub(inner.last_guardrail_check) >= GUARDRAIL_CHECK_INTERVAL_BYTES {
            inner.last_guardrail_check = next_total;
            if let Err(err) = check_disk_space_guardrails(
                &inner.limits.free_check_path,
                inner.limits.archive_free_check_path.as_deref(),
                inner.limits.min_free_bytes,
                inner.limits.max_disk_overhead,
                inner.limits.initial_free_bytes,
                inner.limits.initial_archive_free_bytes,
            ) {
                let io_err = std::io::Error::other(err.to_string());
                inner.error = Some(err);
                return Err(io_err);
            }
        }

        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        // Keep SparseWriter's 4096-byte zero-block buffering intact until finalize().
        Ok(())
    }
}

/// Bounded in-memory `Write` sink used to read RAR4 symlink target payloads (max 4096 B).
pub struct BoundedSymlinkWriter {
    buf: Arc<Mutex<Vec<u8>>>,
    max_bytes: usize,
}

pub struct BoundedSymlinkHandle {
    buf: Arc<Mutex<Vec<u8>>>,
}

impl BoundedSymlinkWriter {
    pub fn new(max_bytes: usize) -> (Self, BoundedSymlinkHandle) {
        let buf = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                buf: Arc::clone(&buf),
                max_bytes,
            },
            BoundedSymlinkHandle { buf },
        )
    }
}

impl BoundedSymlinkHandle {
    pub fn into_bytes(self) -> Result<Vec<u8>, ExtractionError> {
        let guard = self
            .buf
            .lock()
            .map_err(|_| ExtractionError::Archive("Symlink buffer lock poisoned".to_string()))?;
        Ok(guard.clone())
    }
}

impl Write for BoundedSymlinkWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let mut guard = self
            .buf
            .lock()
            .map_err(|_| std::io::Error::other("Symlink buffer lock poisoned"))?;
        let next = guard.len().saturating_add(data.len());
        if next > self.max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("Symlink target exceeds {} byte limit", self.max_bytes),
            ));
        }
        guard.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Runs Unpackr's full pre-extraction security, collision, and resource-limit checks
/// and opens a temporary-file-backed [`SafeEntrySink`] for regular file entries.
pub fn prepare_safe_entry(
    entry: &ArchiveEntryMetadata,
    dest_root: &Path,
    collision_policy: CollisionPolicy,
    limits: EntrySinkLimits,
) -> Result<PreparedEntry, ExtractionError> {
    prepare_safe_entry_with_options(entry, dest_root, collision_policy, limits, false)
}

/// Like [`prepare_safe_entry`], allowing encrypted entries when the caller has already
/// supplied a decryption password to a backend that supports it (e.g. RAR `-p`/`-hp`).
pub fn prepare_safe_entry_with_options(
    entry: &ArchiveEntryMetadata,
    dest_root: &Path,
    collision_policy: CollisionPolicy,
    limits: EntrySinkLimits,
    allow_encrypted: bool,
) -> Result<PreparedEntry, ExtractionError> {
    // 0. Reject encrypted entries before touching disk unless caller explicitly supplied a password
    if entry.is_encrypted() && !allow_encrypted {
        return Err(ExtractionError::EncryptedEntry {
            entry: entry.name.clone(),
        });
    }

    // 0b. Reject forbidden special device nodes (block, char, FIFO, socket)
    if let Err(reason) = check_forbidden_device_type(entry.external_attributes) {
        return Err(ExtractionError::ForbiddenDeviceType {
            entry: entry.name.clone(),
            reason,
        });
    }

    // 1. Path sanitization (traversal, absolute, Windows reserved, ADS, .unpackr/)
    let sanitized = sanitize_entry_path(&entry.name).map_err(|e| ExtractionError::Security {
        entry: entry.name.clone(),
        source: e,
    })?;

    let target_path =
        resolve_safe_dest(dest_root, &sanitized).map_err(|e| ExtractionError::Security {
            entry: entry.name.clone(),
            source: e,
        })?;

    // 2. Symlink traversal & poisoning defense on destination filesystem
    check_symlink_traversal(dest_root, &sanitized).map_err(|e| ExtractionError::Security {
        entry: entry.name.clone(),
        source: e,
    })?;

    // 3. Directories
    if entry.is_dir {
        fs::create_dir_all(&target_path).map_err(|e| ExtractionError::Io {
            entry: entry.name.clone(),
            source: e,
        })?;
        let _ = apply_safe_permissions(&target_path, entry.external_attributes, true);
        return Ok(PreparedEntry::Directory { path: target_path });
    }

    // 4. Symlinks (validated before creation; RAR4 target arrives in payload, RAR5 in metadata)
    if entry.is_symlink {
        if let Some(parent) = target_path.parent() {
            fs::create_dir_all(parent).map_err(|e| ExtractionError::Io {
                entry: entry.name.clone(),
                source: e,
            })?;
        }

        let resolved_target = match collision_policy.resolve_collision(&target_path) {
            Ok(Some(path)) => path,
            Ok(None) => return Ok(PreparedEntry::Skipped { path: target_path }),
            Err(_) => {
                return Err(ExtractionError::DestinationCollision {
                    entry: entry.name.clone(),
                    path: target_path,
                });
            }
        };

        if entry.uncompressed_size > 4096 {
            return Err(ExtractionError::Archive(format!(
                "Symlink target path too long ({} bytes) for entry '{}'",
                entry.uncompressed_size, entry.name
            )));
        }

        return Ok(PreparedEntry::Symlink {
            target_path: resolved_target,
        });
    }

    // 5. Resource limits and decompression bomb ratio pre-check
    if let Some(max_file) = limits.max_file_size {
        if entry.uncompressed_size > max_file {
            return Err(ExtractionError::ResourceLimitExceeded(format!(
                "Entry '{}' uncompressed size is {} bytes, exceeding configured limit of {} bytes",
                entry.name, entry.uncompressed_size, max_file
            )));
        }
    }

    if let Some(rem_total) = limits.remaining_total_bytes {
        if entry.uncompressed_size > rem_total {
            return Err(ExtractionError::ResourceLimitExceeded(format!(
                "Entry '{}' uncompressed size ({} bytes) exceeds remaining total size limit ({} bytes)",
                entry.name, entry.uncompressed_size, rem_total
            )));
        }
    }

    if entry.compressed_size > 0 && limits.max_compression_ratio > 0.0 {
        let ratio = entry.uncompressed_size as f64 / entry.compressed_size as f64;
        let limit =
            effective_max_compression_ratio(entry.uncompressed_size, limits.max_compression_ratio);
        if ratio > limit {
            return Err(ExtractionError::SuspiciousCompressionRatio {
                entry: entry.name.clone(),
                ratio,
                limit,
            });
        }
    }

    // 6. Ensure parent directory exists
    if let Some(parent) = target_path.parent() {
        fs::create_dir_all(parent).map_err(|e| ExtractionError::Io {
            entry: entry.name.clone(),
            source: e,
        })?;
    }

    // 7. Collision policy (Fail, Skip, Overwrite, Rename)
    let resolved_target = match collision_policy.resolve_collision(&target_path) {
        Ok(Some(path)) => path,
        Ok(None) => return Ok(PreparedEntry::Skipped { path: target_path }),
        Err(_) => {
            return Err(ExtractionError::DestinationCollision {
                entry: entry.name.clone(),
                path: target_path,
            });
        }
    };

    // 8. Temporary file path for atomic swap & crash-recovery cleanup
    let temp_path = temp_file_path_for(&resolved_target, entry.index, false);
    let temp_file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&temp_path)
        .map_err(|e| ExtractionError::Io {
            entry: entry.name.clone(),
            source: e,
        })?;

    let enable_sparse = limits.enable_sparse;
    let live_bytes = Arc::new(AtomicU64::new(0));
    let inner = Arc::new(Mutex::new(SafeEntrySinkInner {
        entry_name: entry.name.clone(),
        expected_size: entry.uncompressed_size,
        compressed_size: entry.compressed_size,
        has_crc32: entry.has_crc32,
        expected_crc32: entry.crc32,
        external_attributes: entry.external_attributes,
        resolved_target,
        temp_path: Some(temp_path),
        sparse_writer: Some(SparseWriter::new(temp_file, enable_sparse)),
        crc_hasher: entry.has_crc32.then(Hasher::new),
        blake3_hasher: Some(blake3::Hasher::new()),
        bytes_written: 0,
        last_guardrail_check: 0,
        limits,
        committed: false,
        error: None,
    }));

    Ok(PreparedEntry::File {
        sink: SafeEntrySink {
            inner: Arc::clone(&inner),
            live_bytes: Arc::clone(&live_bytes),
        },
        handle: SafeEntrySinkHandle { inner, live_bytes },
    })
}

#[derive(Debug)]
pub enum WorkerResult {
    Directory {
        path: PathBuf,
    },
    Skipped {
        path: PathBuf,
    },
    Extracted {
        path: PathBuf,
        uncompressed_bytes: u64,
        sparse_bytes_saved: u64,
    },
}

pub struct EntryWorker;

/// Opens a regular file with the access rights required for `File::sync_all()`.
/// On Windows, `FlushFileBuffers` requires write access and returns `ERROR_ACCESS_DENIED` on read-only handles.
fn open_for_sync(path: &Path) -> std::io::Result<File> {
    #[cfg(windows)]
    {
        OpenOptions::new().read(true).write(true).open(path)
    }
    #[cfg(not(windows))]
    {
        File::open(path)
    }
}

/// Durably syncs a file and (on Unix) its parent directory so crash-safe tail
/// truncation can never remove source data before the extracted file is durable.
pub fn fsync_path_and_parent(path: &Path, entry_name: &str) -> Result<(), ExtractionError> {
    open_for_sync(path)
        .and_then(|f| f.sync_all())
        .map_err(|e| ExtractionError::Io {
            entry: entry_name.to_string(),
            source: e,
        })?;
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            if let Ok(dir) = File::open(parent) {
                let _ = dir.sync_all();
            }
        }
    }
    Ok(())
}

fn map_zip_crypto_error(err: anyhow::Error, entry_name: &str) -> ExtractionError {
    let msg = err.to_string();
    if msg.to_ascii_lowercase().contains("zip-aes")
        && msg.to_ascii_lowercase().contains("not enabled")
    {
        ExtractionError::WinZipAesFeatureDisabled
    } else {
        ExtractionError::Archive(format!(
            "Failed to decrypt ZIP entry '{}': {}",
            entry_name, msg
        ))
    }
}

impl EntryWorker {
    /// Streams, decompresses, verifies, and atomically writes a single archive entry.
    pub fn extract_entry(
        archive_file: &mut File,
        entry: &ZipEntryMetadata,
        dest_root: &Path,
        collision_policy: CollisionPolicy,
        enable_sparse: bool,
        max_compression_ratio: f64,
    ) -> Result<WorkerResult, ExtractionError> {
        Self::extract_entry_with_options(
            archive_file,
            entry,
            dest_root,
            collision_policy,
            enable_sparse,
            max_compression_ratio,
            None,
        )
    }

    /// Streams, decompresses, verifies, and atomically writes a single archive entry,
    /// optionally decrypting encrypted ZIP entries (ZipCrypto / WinZip AES AE-1/AE-2)
    /// when `password` is supplied. Returns `(WorkerResult, Option<blake3_hex>)`.
    #[allow(clippy::too_many_arguments)]
    pub fn extract_entry_with_password(
        archive_file: &mut File,
        entry: &ZipEntryMetadata,
        dest_root: &Path,
        collision_policy: CollisionPolicy,
        enable_sparse: bool,
        max_compression_ratio: f64,
        password: Option<&[u8]>,
        stream_ctx: Option<&mut StreamReclaimContext<'_>>,
        fsync_before_rename: bool,
    ) -> Result<(WorkerResult, Option<String>), ExtractionError> {
        Self::extract_entry_with_password_and_buffers(
            archive_file,
            entry,
            dest_root,
            collision_policy,
            enable_sparse,
            max_compression_ratio,
            password,
            stream_ctx,
            fsync_before_rename,
            None,
            false,
        )
    }

    /// Like [`Self::extract_entry_with_password`], but reuses caller-owned decompression
    /// scratch buffers across entries and optionally computes BLAKE3 in a single pass.
    #[allow(clippy::too_many_arguments)]
    pub fn extract_entry_with_password_and_buffers(
        archive_file: &mut File,
        entry: &ZipEntryMetadata,
        dest_root: &Path,
        collision_policy: CollisionPolicy,
        enable_sparse: bool,
        max_compression_ratio: f64,
        password: Option<&[u8]>,
        stream_ctx: Option<&mut StreamReclaimContext<'_>>,
        fsync_before_rename: bool,
        buffer_pool: Option<&mut IoBufferPool>,
        compute_blake3: bool,
    ) -> Result<(WorkerResult, Option<String>), ExtractionError> {
        if !entry.is_encrypted() {
            let (res, b3) = Self::extract_entry_with_options_and_buffers(
                archive_file,
                entry,
                dest_root,
                collision_policy,
                enable_sparse,
                max_compression_ratio,
                stream_ctx,
                buffer_pool,
                compute_blake3,
            )?;
            if fsync_before_rename {
                if let WorkerResult::Extracted { ref path, .. } = res {
                    fsync_path_and_parent(path, &entry.name)?;
                }
            }
            return Ok((res, b3));
        }

        let Some(pw) = password else {
            return Err(ExtractionError::EncryptedEntry {
                entry: entry.name.clone(),
            });
        };

        // 0b. Forbidden special device files (block, character, FIFO, socket)
        if let Err(reason) = check_forbidden_device_type(entry.external_attributes) {
            return Err(ExtractionError::ForbiddenDeviceType {
                entry: entry.name.clone(),
                reason,
            });
        }

        // 1. Path sanitization
        let sanitized =
            sanitize_entry_path(&entry.name).map_err(|e| ExtractionError::Security {
                entry: entry.name.clone(),
                source: e,
            })?;
        let target_path =
            resolve_safe_dest(dest_root, &sanitized).map_err(|e| ExtractionError::Security {
                entry: entry.name.clone(),
                source: e,
            })?;

        // 2. Symlink traversal & poisoning defense
        check_symlink_traversal(dest_root, &sanitized).map_err(|e| ExtractionError::Security {
            entry: entry.name.clone(),
            source: e,
        })?;

        // 3. Directories (rarely flagged encrypted, handle cleanly)
        if entry.is_dir {
            fs::create_dir_all(&target_path).map_err(|e| ExtractionError::Io {
                entry: entry.name.clone(),
                source: e,
            })?;
            let _ = apply_safe_permissions(&target_path, entry.external_attributes, true);
            return Ok((WorkerResult::Directory { path: target_path }, None));
        }

        // 4. Compression bomb defense pre-check
        if entry.compressed_size > 0 && max_compression_ratio > 0.0 {
            let ratio = entry.uncompressed_size as f64 / entry.compressed_size as f64;
            let effective_max_ratio =
                effective_max_compression_ratio(entry.uncompressed_size, max_compression_ratio);
            if ratio > effective_max_ratio {
                return Err(ExtractionError::SuspiciousCompressionRatio {
                    entry: entry.name.clone(),
                    ratio,
                    limit: effective_max_ratio,
                });
            }
        }

        // 5. Inspect Local File Header encryption metadata before touching disk
        let enc_info = ZipInspector::inspect_entry_encryption(archive_file, entry)
            .map_err(|e| map_zip_crypto_error(e, &entry.name))?;
        let actual_method = match enc_info {
            ZipEncryptionInfo::WinZipAes(info) => CompressionMethod::from_u16(info.actual_method),
            ZipEncryptionInfo::ZipCrypto { .. } | ZipEncryptionInfo::None => {
                entry.compression_method
            }
        };

        // 6. Symlinks
        if entry.is_symlink {
            if let Some(parent) = target_path.parent() {
                fs::create_dir_all(parent).map_err(|e| ExtractionError::Io {
                    entry: entry.name.clone(),
                    source: e,
                })?;
            }
            let resolved_target = match collision_policy.resolve_collision(&target_path) {
                Ok(Some(path)) => path,
                Ok(None) => return Ok((WorkerResult::Skipped { path: target_path }, None)),
                Err(_) => {
                    return Err(ExtractionError::DestinationCollision {
                        entry: entry.name.clone(),
                        path: target_path,
                    });
                }
            };
            if entry.uncompressed_size > 4096 {
                return Err(ExtractionError::Archive(format!(
                    "Symlink target path too long ({} bytes) for entry '{}'",
                    entry.uncompressed_size, entry.name
                )));
            }
            let target_bytes =
                Self::read_encrypted_entry_bytes(archive_file, entry, enc_info, actual_method, pw)?;
            let created = create_safe_symlink(dest_root, entry, resolved_target, &target_bytes)?;
            let b3 = compute_blake3.then(|| blake3::hash(&target_bytes).to_hex().to_string());
            return Ok((
                WorkerResult::Extracted {
                    path: created,
                    uncompressed_bytes: entry.uncompressed_size,
                    sparse_bytes_saved: 0,
                },
                b3,
            ));
        }

        // 7. Ensure parent directory exists
        if let Some(parent) = target_path.parent() {
            fs::create_dir_all(parent).map_err(|e| ExtractionError::Io {
                entry: entry.name.clone(),
                source: e,
            })?;
        }

        // 8. Collision policy
        let resolved_target = match collision_policy.resolve_collision(&target_path) {
            Ok(Some(path)) => path,
            Ok(None) => return Ok((WorkerResult::Skipped { path: target_path }, None)),
            Err(_) => {
                return Err(ExtractionError::DestinationCollision {
                    entry: entry.name.clone(),
                    path: target_path,
                });
            }
        };

        // 9. Validate password / open decryptor BEFORE creating any temp file when possible
        let configured_buf = stream_ctx
            .as_deref()
            .map(|c| c.io_buffer_bytes)
            .or_else(|| buffer_pool.as_ref().map(|p| p.in_buf.len()))
            .unwrap_or(DEFAULT_IO_BUFFER_BYTES);
        let io_buf_size = adaptive_io_buffer_bytes(
            configured_buf,
            cached_available_ram_bytes(),
            entry.compressed_size,
        );
        archive_file
            .seek(SeekFrom::Start(entry.data_offset))
            .map_err(|e| ExtractionError::Io {
                entry: entry.name.clone(),
                source: e,
            })?;
        let decryptor = ZipDecryptor::open(
            std::io::Read::by_ref(archive_file).take(entry.compressed_size),
            entry.compressed_size,
            enc_info,
            pw,
        )
        .map_err(|e| map_zip_crypto_error(e, &entry.name))?;

        // 10. Create temp file for atomic swap (cleaned up on ANY error)
        let temp_path = temp_file_path_for(&resolved_target, entry.index, false);
        let temp_file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&temp_path)
            .map_err(|e| ExtractionError::Io {
                entry: entry.name.clone(),
                source: e,
            })?;

        let extraction_res = Self::stream_decompress_encrypted(
            decryptor,
            actual_method,
            entry,
            temp_file,
            enable_sparse,
            io_buf_size,
            buffer_pool,
            compute_blake3,
        );

        match extraction_res {
            Ok((bytes_written, sparse_saved, blake3_hex)) => {
                if fsync_before_rename {
                    if let Err(e) = open_for_sync(&temp_path).and_then(|f| f.sync_all()) {
                        let _ = fs::remove_file(&temp_path);
                        return Err(ExtractionError::Io {
                            entry: entry.name.clone(),
                            source: e,
                        });
                    }
                }
                let _ = apply_safe_permissions(&temp_path, entry.external_attributes, false);
                fs::rename(&temp_path, &resolved_target).map_err(|e| {
                    let _ = fs::remove_file(&temp_path);
                    ExtractionError::Io {
                        entry: entry.name.clone(),
                        source: e,
                    }
                })?;
                if fsync_before_rename {
                    #[cfg(unix)]
                    if let Some(parent) = resolved_target.parent() {
                        if let Ok(dir) = File::open(parent) {
                            let _ = dir.sync_all();
                        }
                    }
                }
                Ok((
                    WorkerResult::Extracted {
                        path: resolved_target,
                        uncompressed_bytes: bytes_written,
                        sparse_bytes_saved: sparse_saved,
                    },
                    blake3_hex,
                ))
            }
            Err(err) => {
                let _ = fs::remove_file(&temp_path);
                Err(err)
            }
        }
    }

    /// Streams, decompresses, verifies, and atomically writes a single archive entry,
    /// optionally performing mid-entry progressive hole punching and free-space guardrails.
    pub fn extract_entry_with_options(
        archive_file: &mut File,
        entry: &ZipEntryMetadata,
        dest_root: &Path,
        collision_policy: CollisionPolicy,
        enable_sparse: bool,
        max_compression_ratio: f64,
        stream_ctx: Option<&mut StreamReclaimContext<'_>>,
    ) -> Result<WorkerResult, ExtractionError> {
        let (res, _) = Self::extract_entry_with_options_and_buffers(
            archive_file,
            entry,
            dest_root,
            collision_policy,
            enable_sparse,
            max_compression_ratio,
            stream_ctx,
            None,
            false,
        )?;
        Ok(res)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn extract_entry_with_options_and_buffers(
        archive_file: &mut File,
        entry: &ZipEntryMetadata,
        dest_root: &Path,
        collision_policy: CollisionPolicy,
        enable_sparse: bool,
        max_compression_ratio: f64,
        mut stream_ctx: Option<&mut StreamReclaimContext<'_>>,
        buffer_pool: Option<&mut IoBufferPool>,
        compute_blake3: bool,
    ) -> Result<(WorkerResult, Option<String>), ExtractionError> {
        // 0. Reject encrypted entries before touching disk or punching anything
        if entry.is_encrypted() {
            return Err(ExtractionError::EncryptedEntry {
                entry: entry.name.clone(),
            });
        }

        // 0b. Forbidden special device files (block, character, FIFO, socket)
        if let Err(reason) = check_forbidden_device_type(entry.external_attributes) {
            return Err(ExtractionError::ForbiddenDeviceType {
                entry: entry.name.clone(),
                reason,
            });
        }

        // 1. Path sanitization (Zip Slip defense, Windows devices, .unpackr protection)
        let sanitized =
            sanitize_entry_path(&entry.name).map_err(|e| ExtractionError::Security {
                entry: entry.name.clone(),
                source: e,
            })?;

        let target_path =
            resolve_safe_dest(dest_root, &sanitized).map_err(|e| ExtractionError::Security {
                entry: entry.name.clone(),
                source: e,
            })?;

        // 2. Symlink traversal & poisoning defense on filesystem
        check_symlink_traversal(dest_root, &sanitized).map_err(|e| ExtractionError::Security {
            entry: entry.name.clone(),
            source: e,
        })?;

        // 3. Handle directory entries
        if entry.is_dir {
            fs::create_dir_all(&target_path).map_err(|e| ExtractionError::Io {
                entry: entry.name.clone(),
                source: e,
            })?;
            let _ = apply_safe_permissions(&target_path, entry.external_attributes, true);
            return Ok((WorkerResult::Directory { path: target_path }, None));
        }

        // 4. Handle symlink entries
        if entry.is_symlink {
            if let Some(parent) = target_path.parent() {
                fs::create_dir_all(parent).map_err(|e| ExtractionError::Io {
                    entry: entry.name.clone(),
                    source: e,
                })?;
            }

            let resolved_target = match collision_policy.resolve_collision(&target_path) {
                Ok(Some(path)) => path,
                Ok(None) => return Ok((WorkerResult::Skipped { path: target_path }, None)),
                Err(_) => {
                    return Err(ExtractionError::DestinationCollision {
                        entry: entry.name.clone(),
                        path: target_path,
                    });
                }
            };

            // Read the symlink target path bytes (limit to safe path length, e.g. 4096 bytes)
            if entry.uncompressed_size > 4096 {
                return Err(ExtractionError::Archive(format!(
                    "Symlink target path too long ({} bytes) for entry '{}'",
                    entry.uncompressed_size, entry.name
                )));
            }

            let target_bytes = Self::read_entry_bytes(archive_file, entry)?;
            #[cfg(unix)]
            let b3 = compute_blake3.then(|| blake3::hash(&target_bytes).to_hex().to_string());
            #[cfg(not(unix))]
            let _ = compute_blake3;
            let target_str = String::from_utf8(target_bytes).map_err(|_| {
                ExtractionError::Archive(format!(
                    "Symlink target for entry '{}' is not valid UTF-8",
                    entry.name
                ))
            })?;

            // Validate symlink target safety (prevent escaping dest_root)
            let symlink_dir = resolved_target.parent().unwrap_or(dest_root);
            validate_symlink_target(dest_root, symlink_dir, &target_str).map_err(|e| {
                ExtractionError::Security {
                    entry: entry.name.clone(),
                    source: e,
                }
            })?;

            #[cfg(unix)]
            {
                let temp_filename = format!(
                    ".{}.unpackr_tmp_symlink_{}",
                    resolved_target
                        .file_name()
                        .map(|s| s.to_string_lossy().to_string())
                        .unwrap_or_else(|| "link".to_string()),
                    entry.index
                );
                let temp_path = symlink_dir.join(temp_filename);
                let _ = fs::remove_file(&temp_path);
                std::os::unix::fs::symlink(&target_str, &temp_path).map_err(|e| {
                    ExtractionError::Io {
                        entry: entry.name.clone(),
                        source: e,
                    }
                })?;
                fs::rename(&temp_path, &resolved_target).map_err(|e| {
                    let _ = fs::remove_file(&temp_path);
                    ExtractionError::Io {
                        entry: entry.name.clone(),
                        source: e,
                    }
                })?;

                return Ok((
                    WorkerResult::Extracted {
                        path: resolved_target,
                        uncompressed_bytes: entry.uncompressed_size,
                        sparse_bytes_saved: 0,
                    },
                    b3,
                ));
            }

            #[cfg(not(unix))]
            {
                return Err(ExtractionError::Archive(
                    "Symlink creation is not supported on this platform".to_string(),
                ));
            }
        }

        // 5. Compression bomb defense: tiered ratio check across all sizes (P2-08)
        if entry.compressed_size > 0 && max_compression_ratio > 0.0 {
            let ratio = entry.uncompressed_size as f64 / entry.compressed_size as f64;
            let effective_max_ratio = if entry.uncompressed_size <= 10 * 1024 * 1024 {
                max_compression_ratio.max(1500.0)
            } else {
                max_compression_ratio
            };
            if ratio > effective_max_ratio {
                return Err(ExtractionError::SuspiciousCompressionRatio {
                    entry: entry.name.clone(),
                    ratio,
                    limit: effective_max_ratio,
                });
            }
        }

        // 6. Ensure parent directory exists
        if let Some(parent) = target_path.parent() {
            fs::create_dir_all(parent).map_err(|e| ExtractionError::Io {
                entry: entry.name.clone(),
                source: e,
            })?;
        }

        // 7. Collision policy check
        let resolved_target = match collision_policy.resolve_collision(&target_path) {
            Ok(Some(path)) => path,
            Ok(None) => return Ok((WorkerResult::Skipped { path: target_path }, None)),
            Err(_) => {
                return Err(ExtractionError::DestinationCollision {
                    entry: entry.name.clone(),
                    path: target_path,
                })
            }
        };

        // 8. Temporary file path for atomic swap
        let temp_filename = format!(
            ".{}.unpackr_tmp_{}",
            resolved_target
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| "file".to_string()),
            entry.index
        );
        let temp_path = resolved_target
            .parent()
            .unwrap_or_else(|| Path::new(""))
            .join(temp_filename);

        let temp_file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&temp_path)
            .map_err(|e| ExtractionError::Io {
                entry: entry.name.clone(),
                source: e,
            })?;

        // 9. Streaming Decompression & In-flight CRC-32 Calculation
        if let Some(ctx) = stream_ctx.as_deref_mut() {
            ctx.next_punch_cursor = entry.data_offset;
            ctx.punched_this_entry = 0;
        }
        let extraction_res = Self::stream_decompress(
            archive_file,
            entry,
            temp_file,
            enable_sparse,
            stream_ctx,
            buffer_pool,
            compute_blake3,
        );

        match extraction_res {
            Ok((bytes_written, sparse_saved, b3)) => {
                // Apply safe sanitized permissions before atomic rename
                let _ = apply_safe_permissions(&temp_path, entry.external_attributes, false);

                // 10. Atomic Rename on verified output
                fs::rename(&temp_path, &resolved_target).map_err(|e| {
                    let _ = fs::remove_file(&temp_path);
                    ExtractionError::Io {
                        entry: entry.name.clone(),
                        source: e,
                    }
                })?;

                Ok((
                    WorkerResult::Extracted {
                        path: resolved_target,
                        uncompressed_bytes: bytes_written,
                        sparse_bytes_saved: sparse_saved,
                    },
                    b3,
                ))
            }
            Err(err) => {
                // Cleanup temp file on failure
                let _ = fs::remove_file(&temp_path);
                Err(err)
            }
        }
    }

    fn maybe_reclaim_and_check(
        stream_ctx: &mut Option<&mut StreamReclaimContext<'_>>,
        entry: &ZipEntryMetadata,
        entry_end: u64,
        confirmed_consumed: u64,
        bytes_written: u64,
        last_check_consumed: &mut u64,
        last_check_written: &mut u64,
    ) -> Result<(), ExtractionError> {
        let ctx = match stream_ctx.as_deref_mut() {
            Some(c) => c,
            None => return Ok(()),
        };

        if let Some(cancel) = ctx.cancel_token {
            if cancel.load(Ordering::Relaxed) {
                return Err(ExtractionError::Archive(
                    "Extraction cancelled by user".to_string(),
                ));
            }
        }

        if let Some(pause) = ctx.pause_token {
            if pause.load(Ordering::Relaxed) {
                let ranges_snap = ctx
                    .async_puncher
                    .as_deref()
                    .map(|p| p.reclaimed_ranges_snapshot())
                    .or_else(|| {
                        ctx.puncher
                            .as_deref()
                            .map(|p| p.reclaimed_ranges().to_vec())
                    })
                    .unwrap_or_default();
                if let Some(cb) = ctx.on_stream_progress.as_deref_mut() {
                    cb(
                        bytes_written,
                        ctx.punched_this_entry,
                        confirmed_consumed,
                        true,
                        &ranges_snap,
                    );
                }
                while pause.load(Ordering::Relaxed) {
                    if let Some(cancel) = ctx.cancel_token {
                        if cancel.load(Ordering::Relaxed) {
                            return Err(ExtractionError::Archive(
                                "Extraction cancelled by user".to_string(),
                            ));
                        }
                    }
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
            }
        }

        let interval = ctx.punch_interval_bytes.max(65_536);
        let consumed_delta = confirmed_consumed.saturating_sub(*last_check_consumed);
        let written_delta = bytes_written.saturating_sub(*last_check_written);

        if consumed_delta < interval && written_delta < GUARDRAIL_CHECK_INTERVAL_BYTES {
            return Ok(());
        }

        // 1. Punch already-consumed input FIRST so free-space checks reflect reclaimed clusters.
        let mut punched_now = 0u64;
        if ctx.stream_reclaim && consumed_delta >= interval {
            let safe_end = confirmed_consumed
                .saturating_sub(ctx.safety_margin_bytes)
                .min(entry_end);
            if let Some(async_p) = ctx.async_puncher.as_deref_mut() {
                if async_p.unsupported_fs() {
                    ctx.stream_reclaim = false;
                } else if safe_end > ctx.next_punch_cursor {
                    // Pre-compute inward-aligned range so queued intervals are strictly non-overlapping;
                    // the worker thread re-validates every safety barrier inside `punch_range_bounded`.
                    let len = safe_end - ctx.next_punch_cursor;
                    if let Some((r_start, r_len)) = compute_inward_reclaim_range(
                        ctx.next_punch_cursor,
                        len,
                        async_p.block_size(),
                    ) {
                        let r_end = r_start.saturating_add(r_len);
                        async_p
                            .enqueue(PunchRequest {
                                start: r_start,
                                end: r_end,
                                safe_entry_start: entry.data_offset,
                                safe_entry_end: entry_end,
                            })
                            .map_err(|e| {
                                ExtractionError::Archive(format!(
                                    "Mid-entry async reclamation failed for '{}': {}",
                                    entry.name, e
                                ))
                            })?;
                        ctx.next_punch_cursor = r_end;
                    }
                }
                let bg_punched = async_p.punched_bytes();
                if bg_punched > ctx.punched_this_entry {
                    punched_now = bg_punched - ctx.punched_this_entry;
                    ctx.punched_this_entry = bg_punched;
                }
            } else if let Some(puncher) = ctx.puncher.as_deref_mut() {
                if safe_end > ctx.next_punch_cursor {
                    match puncher.punch_range_bounded(
                        ctx.next_punch_cursor,
                        safe_end,
                        entry.data_offset,
                        entry_end,
                    ) {
                        Ok((punched, new_cursor)) => {
                            if punched > 0 {
                                ctx.next_punch_cursor = new_cursor;
                                ctx.punched_this_entry =
                                    ctx.punched_this_entry.saturating_add(punched);
                                punched_now = punched;
                            }
                        }
                        Err(ReclamationError::UnsupportedFilesystem) => {
                            ctx.stream_reclaim = false;
                        }
                        Err(e) => {
                            return Err(ExtractionError::Archive(format!(
                                "Mid-entry reclamation failed for '{}': {}",
                                entry.name, e
                            )));
                        }
                    }
                }
            }
            *last_check_consumed = confirmed_consumed;
        } else if let Some(async_p) = ctx.async_puncher.as_deref() {
            let bg_punched = async_p.punched_bytes();
            if bg_punched > ctx.punched_this_entry {
                punched_now = bg_punched - ctx.punched_this_entry;
                ctx.punched_this_entry = bg_punched;
            }
        }

        // 2. Enforce hard free-space floor and max net disk growth cap.
        if written_delta >= GUARDRAIL_CHECK_INTERVAL_BYTES
            || consumed_delta >= interval
            || punched_now > 0
        {
            check_disk_space_guardrails(
                ctx.free_check_path,
                ctx.archive_free_check_path,
                ctx.min_free_bytes,
                ctx.max_disk_overhead,
                ctx.initial_free_bytes,
                ctx.initial_archive_free_bytes,
            )?;
            *last_check_written = bytes_written;
            let ranges_snap = ctx
                .async_puncher
                .as_deref()
                .map(|p| p.reclaimed_ranges_snapshot())
                .or_else(|| {
                    ctx.puncher
                        .as_deref()
                        .map(|p| p.reclaimed_ranges().to_vec())
                })
                .unwrap_or_default();
            if let Some(cb) = ctx.on_stream_progress.as_deref_mut() {
                cb(
                    bytes_written,
                    ctx.punched_this_entry,
                    confirmed_consumed,
                    false,
                    &ranges_snap,
                );
            }
        }

        Ok(())
    }

    fn stream_decompress(
        archive_file: &mut File,
        entry: &ZipEntryMetadata,
        temp_file: File,
        enable_sparse: bool,
        mut stream_ctx: Option<&mut StreamReclaimContext<'_>>,
        buffer_pool: Option<&mut IoBufferPool>,
        compute_blake3: bool,
    ) -> Result<(u64, u64, Option<String>), ExtractionError> {
        let mut sparse_writer = SparseWriter::new(temp_file, enable_sparse);
        let mut hasher = Hasher::new();
        let mut b3_hasher = compute_blake3.then(blake3::Hasher::new);
        let mut total_uncompressed_bytes = 0u64;
        let entry_end = entry.checked_data_end_offset().ok_or_else(|| {
            ExtractionError::Archive(format!("Entry '{}' data range overflows u64", entry.name))
        })?;

        let mut last_check_consumed = entry.data_offset;
        let mut last_check_written = 0u64;

        // Seek to exact data offset
        archive_file
            .seek(SeekFrom::Start(entry.data_offset))
            .map_err(|e| ExtractionError::Io {
                entry: entry.name.clone(),
                source: e,
            })?;

        let configured_buf = stream_ctx
            .as_deref()
            .map(|c| c.io_buffer_bytes)
            .or_else(|| buffer_pool.as_ref().map(|p| p.in_buf.len()))
            .unwrap_or(DEFAULT_IO_BUFFER_BYTES);
        let io_buf_size = adaptive_io_buffer_bytes(
            configured_buf,
            cached_available_ram_bytes(),
            entry.compressed_size,
        );

        let mut decoder = create_decoder(entry.compression_method, &entry.name)?;

        // Unified streaming loop with caller-owned (optionally pooled) buffers:
        // unread bytes remain strictly inside `in_buf[in_pos..in_len]` and are NEVER
        // counted in `confirmed_consumed`, so mid-entry hole punching is safe for ALL codecs.
        let mut local_pool;
        let (in_buf, out_buf) = match buffer_pool {
            Some(pool) => pool.slices_mut(io_buf_size),
            None => {
                local_pool = IoBufferPool::new(io_buf_size);
                local_pool.slices_mut(io_buf_size)
            }
        };
        let mut in_pos = 0usize;
        let mut in_len = 0usize;
        let mut remaining_in_archive = entry.compressed_size;
        let mut raw_read = 0u64;

        loop {
            if in_pos == in_len && remaining_in_archive > 0 {
                let to_read = (in_buf.len() as u64).min(remaining_in_archive) as usize;
                let n =
                    archive_file
                        .read(&mut in_buf[..to_read])
                        .map_err(|e| ExtractionError::Io {
                            entry: entry.name.clone(),
                            source: e,
                        })?;
                if n == 0 {
                    return Err(ExtractionError::Archive(format!(
                        "Unexpected EOF reading {} entry '{}' ({} compressed bytes remaining)",
                        entry.compression_method.as_str(),
                        entry.name,
                        remaining_in_archive
                    )));
                }
                in_pos = 0;
                in_len = n;
                remaining_in_archive -= n as u64;
                raw_read += n as u64;
            }

            let eof = remaining_in_archive == 0;
            if in_pos == in_len && eof && !decoder.has_unfinished_frame() {
                break;
            }

            let step = decoder.decode(&in_buf[in_pos..in_len], out_buf, eof)?;
            in_pos += step.consumed;

            if step.produced > 0 {
                let next_total = total_uncompressed_bytes
                    .checked_add(step.produced as u64)
                    .ok_or_else(|| ExtractionError::SizeMismatch {
                        entry: entry.name.clone(),
                        expected: entry.uncompressed_size,
                        actual: u64::MAX,
                    })?;
                if next_total > entry.uncompressed_size {
                    return Err(ExtractionError::SizeMismatch {
                        entry: entry.name.clone(),
                        expected: entry.uncompressed_size,
                        actual: next_total,
                    });
                }

                hasher.update(&out_buf[..step.produced]);
                if let Some(ref mut b3) = b3_hasher {
                    b3.update(&out_buf[..step.produced]);
                }
                sparse_writer
                    .write_chunk(&out_buf[..step.produced])
                    .map_err(|e| ExtractionError::Io {
                        entry: entry.name.clone(),
                        source: e,
                    })?;
                total_uncompressed_bytes = next_total;
            }

            let unread_in_buf = (in_len - in_pos) as u64;
            let confirmed_consumed = entry
                .data_offset
                .saturating_add(raw_read.saturating_sub(unread_in_buf));

            Self::maybe_reclaim_and_check(
                &mut stream_ctx,
                entry,
                entry_end,
                confirmed_consumed,
                total_uncompressed_bytes,
                &mut last_check_consumed,
                &mut last_check_written,
            )?;

            if step.finished {
                if in_pos < in_len || remaining_in_archive > 0 {
                    if decoder.supports_multi_stream() {
                        decoder.reset()?;
                        continue;
                    }
                    break;
                }
                break;
            }

            if step.consumed == 0 && step.produced == 0 {
                if eof {
                    return Err(ExtractionError::Archive(format!(
                        "{} decoder made no progress at EOF on entry '{}'",
                        entry.compression_method.as_str(),
                        entry.name
                    )));
                }
                // Compact unread tail and fill the remainder of `in_buf` so codecs needing
                // a full header/block prefix always make forward progress.
                in_buf.copy_within(in_pos..in_len, 0);
                let unread = in_len - in_pos;
                in_pos = 0;
                in_len = unread;
                let space = in_buf.len() - in_len;
                if space == 0 {
                    return Err(ExtractionError::Archive(format!(
                        "{} decoder made no progress with full input buffer on entry '{}'",
                        entry.compression_method.as_str(),
                        entry.name
                    )));
                }
                let to_read = (space as u64).min(remaining_in_archive) as usize;
                let n = archive_file
                    .read(&mut in_buf[in_len..in_len + to_read])
                    .map_err(|e| ExtractionError::Io {
                        entry: entry.name.clone(),
                        source: e,
                    })?;
                if n == 0 {
                    return Err(ExtractionError::Archive(format!(
                        "Unexpected EOF refilling buffer for {} entry '{}'",
                        entry.compression_method.as_str(),
                        entry.name
                    )));
                }
                in_len += n;
                remaining_in_archive -= n as u64;
                raw_read += n as u64;
            }
        }

        // Verify uncompressed size
        if total_uncompressed_bytes != entry.uncompressed_size {
            return Err(ExtractionError::SizeMismatch {
                entry: entry.name.clone(),
                expected: entry.uncompressed_size,
                actual: total_uncompressed_bytes,
            });
        }

        // Verify CRC-32
        let computed_crc = hasher.finalize();
        if computed_crc != entry.crc32 {
            return Err(ExtractionError::CrcMismatch {
                entry: entry.name.clone(),
                expected: entry.crc32,
                actual: computed_crc,
            });
        }

        // Finalize sparse writer
        let sparse_saved =
            sparse_writer
                .finish(entry.uncompressed_size)
                .map_err(|e| ExtractionError::Io {
                    entry: entry.name.clone(),
                    source: e,
                })?;

        let blake3_hex = b3_hasher.map(|h| h.finalize().to_hex().to_string());
        Ok((total_uncompressed_bytes, sparse_saved, blake3_hex))
    }

    #[allow(clippy::too_many_arguments)]
    fn stream_decompress_encrypted<R: Read>(
        mut decryptor: ZipDecryptor<R>,
        actual_method: CompressionMethod,
        entry: &ZipEntryMetadata,
        temp_file: File,
        enable_sparse: bool,
        io_buf_size: usize,
        buffer_pool: Option<&mut IoBufferPool>,
        compute_blake3: bool,
    ) -> Result<(u64, u64, Option<String>), ExtractionError> {
        let mut sparse_writer = SparseWriter::new(temp_file, enable_sparse);
        let mut crc_hasher = entry.has_crc32.then(Hasher::new);
        let mut b3_hasher = compute_blake3.then(blake3::Hasher::new);
        let mut total_uncompressed_bytes = 0u64;

        let mut decoder = create_decoder(actual_method, &entry.name)?;
        let mut local_pool;
        let (in_buf, out_buf) = match buffer_pool {
            Some(pool) => pool.slices_mut(io_buf_size),
            None => {
                local_pool = IoBufferPool::new(io_buf_size);
                local_pool.slices_mut(io_buf_size)
            }
        };
        let mut in_pos = 0usize;
        let mut in_len = 0usize;
        let mut eof = false;

        loop {
            if in_pos == in_len && !eof {
                let n = decryptor.read(in_buf).map_err(|e| {
                    ExtractionError::Archive(format!(
                        "Decryption failed for entry '{}': {}",
                        entry.name, e
                    ))
                })?;
                if n == 0 {
                    eof = true;
                } else {
                    in_pos = 0;
                    in_len = n;
                }
            }

            if in_pos == in_len && eof && !decoder.has_unfinished_frame() {
                break;
            }

            let step = decoder.decode(&in_buf[in_pos..in_len], out_buf, eof)?;
            in_pos += step.consumed;

            if step.produced > 0 {
                let next_total = total_uncompressed_bytes
                    .checked_add(step.produced as u64)
                    .ok_or_else(|| ExtractionError::SizeMismatch {
                        entry: entry.name.clone(),
                        expected: entry.uncompressed_size,
                        actual: u64::MAX,
                    })?;
                if next_total > entry.uncompressed_size {
                    return Err(ExtractionError::SizeMismatch {
                        entry: entry.name.clone(),
                        expected: entry.uncompressed_size,
                        actual: next_total,
                    });
                }

                if let Some(ref mut h) = crc_hasher {
                    h.update(&out_buf[..step.produced]);
                }
                if let Some(ref mut b3) = b3_hasher {
                    b3.update(&out_buf[..step.produced]);
                }
                sparse_writer
                    .write_chunk(&out_buf[..step.produced])
                    .map_err(|e| ExtractionError::Io {
                        entry: entry.name.clone(),
                        source: e,
                    })?;
                total_uncompressed_bytes = next_total;
            }

            if step.finished {
                if in_pos < in_len || !eof {
                    if decoder.supports_multi_stream() {
                        decoder.reset()?;
                        continue;
                    }
                    break;
                }
                break;
            }

            if step.consumed == 0 && step.produced == 0 {
                if eof {
                    return Err(ExtractionError::Archive(format!(
                        "{} decoder made no progress at EOF on encrypted entry '{}'",
                        actual_method.as_str(),
                        entry.name
                    )));
                }
                in_buf.copy_within(in_pos..in_len, 0);
                let unread = in_len - in_pos;
                in_pos = 0;
                in_len = unread;
                let space = in_buf.len() - in_len;
                if space == 0 {
                    return Err(ExtractionError::Archive(format!(
                        "{} decoder made no progress with full input buffer on encrypted entry '{}'",
                        actual_method.as_str(),
                        entry.name
                    )));
                }
                let n = decryptor.read(&mut in_buf[in_len..]).map_err(|e| {
                    ExtractionError::Archive(format!(
                        "Decryption failed for entry '{}': {}",
                        entry.name, e
                    ))
                })?;
                if n == 0 {
                    eof = true;
                } else {
                    in_len += n;
                }
            }
        }

        // Drain any remaining ciphertext so WinZip AES HMAC-SHA1-80 footer verification always runs.
        if !eof {
            let mut drain = [0u8; 4096];
            loop {
                let n = decryptor.read(&mut drain).map_err(|e| {
                    ExtractionError::Archive(format!(
                        "Authentication failed for entry '{}': {}",
                        entry.name, e
                    ))
                })?;
                if n == 0 {
                    break;
                }
            }
        }
        if !decryptor.is_authenticated() {
            return Err(ExtractionError::Archive(format!(
                "Encrypted entry '{}' failed authentication check",
                entry.name
            )));
        }

        if total_uncompressed_bytes != entry.uncompressed_size {
            return Err(ExtractionError::SizeMismatch {
                entry: entry.name.clone(),
                expected: entry.uncompressed_size,
                actual: total_uncompressed_bytes,
            });
        }

        if let Some(h) = crc_hasher {
            let computed_crc = h.finalize();
            if computed_crc != entry.crc32 {
                return Err(ExtractionError::CrcMismatch {
                    entry: entry.name.clone(),
                    expected: entry.crc32,
                    actual: computed_crc,
                });
            }
        }

        let sparse_saved =
            sparse_writer
                .finish(entry.uncompressed_size)
                .map_err(|e| ExtractionError::Io {
                    entry: entry.name.clone(),
                    source: e,
                })?;

        Ok((
            total_uncompressed_bytes,
            sparse_saved,
            b3_hasher.map(|h| h.finalize().to_hex().to_string()),
        ))
    }

    fn read_encrypted_entry_bytes(
        archive_file: &mut File,
        entry: &ZipEntryMetadata,
        enc_info: ZipEncryptionInfo,
        actual_method: CompressionMethod,
        password: &[u8],
    ) -> Result<Vec<u8>, ExtractionError> {
        archive_file
            .seek(SeekFrom::Start(entry.data_offset))
            .map_err(|e| ExtractionError::Io {
                entry: entry.name.clone(),
                source: e,
            })?;
        let mut decryptor = ZipDecryptor::open(
            std::io::Read::by_ref(archive_file).take(entry.compressed_size),
            entry.compressed_size,
            enc_info,
            password,
        )
        .map_err(|e| map_zip_crypto_error(e, &entry.name))?;

        let mut compressed = Vec::new();
        decryptor.read_to_end(&mut compressed).map_err(|e| {
            ExtractionError::Archive(format!(
                "Decryption failed for entry '{}': {}",
                entry.name, e
            ))
        })?;
        if !decryptor.is_authenticated() {
            return Err(ExtractionError::Archive(format!(
                "Encrypted entry '{}' failed authentication check",
                entry.name
            )));
        }

        let mut decoder = create_decoder(actual_method, &entry.name)?;
        let mut data = Vec::with_capacity(entry.uncompressed_size as usize);
        let mut out_buf = [0u8; 4096];
        let mut pos = 0usize;
        loop {
            let step = decoder.decode(&compressed[pos..], &mut out_buf, true)?;
            pos += step.consumed;
            if data.len().saturating_add(step.produced) as u64 > entry.uncompressed_size {
                return Err(ExtractionError::SizeMismatch {
                    entry: entry.name.clone(),
                    expected: entry.uncompressed_size,
                    actual: (data.len() + step.produced) as u64,
                });
            }
            data.extend_from_slice(&out_buf[..step.produced]);
            if step.finished {
                if pos < compressed.len() && decoder.supports_multi_stream() {
                    decoder.reset()?;
                    continue;
                }
                break;
            }
            if step.consumed == 0 && step.produced == 0 {
                break;
            }
        }
        if data.len() as u64 != entry.uncompressed_size {
            return Err(ExtractionError::SizeMismatch {
                entry: entry.name.clone(),
                expected: entry.uncompressed_size,
                actual: data.len() as u64,
            });
        }
        if entry.has_crc32 {
            let computed_crc = crc32fast::hash(&data);
            if computed_crc != entry.crc32 {
                return Err(ExtractionError::CrcMismatch {
                    entry: entry.name.clone(),
                    expected: entry.crc32,
                    actual: computed_crc,
                });
            }
        }
        Ok(data)
    }

    fn read_entry_bytes(
        archive_file: &mut File,
        entry: &ZipEntryMetadata,
    ) -> Result<Vec<u8>, ExtractionError> {
        archive_file
            .seek(SeekFrom::Start(entry.data_offset))
            .map_err(|e| ExtractionError::Io {
                entry: entry.name.clone(),
                source: e,
            })?;

        let mut compressed = vec![0u8; entry.compressed_size as usize];
        archive_file
            .read_exact(&mut compressed)
            .map_err(|e| ExtractionError::Io {
                entry: entry.name.clone(),
                source: e,
            })?;

        let mut decoder = create_decoder(entry.compression_method, &entry.name)?;
        let mut data = Vec::with_capacity(entry.uncompressed_size as usize);
        let mut out_buf = [0u8; 4096];
        let mut pos = 0usize;
        loop {
            let step = decoder.decode(&compressed[pos..], &mut out_buf, true)?;
            pos += step.consumed;
            if data.len().saturating_add(step.produced) as u64 > entry.uncompressed_size {
                return Err(ExtractionError::SizeMismatch {
                    entry: entry.name.clone(),
                    expected: entry.uncompressed_size,
                    actual: (data.len() + step.produced) as u64,
                });
            }
            data.extend_from_slice(&out_buf[..step.produced]);
            if step.finished {
                if pos < compressed.len() && decoder.supports_multi_stream() {
                    decoder.reset()?;
                    continue;
                }
                break;
            }
            if step.consumed == 0 && step.produced == 0 {
                break;
            }
        }

        if data.len() as u64 != entry.uncompressed_size {
            return Err(ExtractionError::SizeMismatch {
                entry: entry.name.clone(),
                expected: entry.uncompressed_size,
                actual: data.len() as u64,
            });
        }

        let mut hasher = Hasher::new();
        hasher.update(&data);
        let computed_crc = hasher.finalize();
        if computed_crc != entry.crc32 {
            return Err(ExtractionError::CrcMismatch {
                entry: entry.name.clone(),
                expected: entry.crc32,
                actual: computed_crc,
            });
        }

        Ok(data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive::{CompressionMethod, EntryState};
    use tempfile::TempDir;

    fn make_entry(name: &str, size: u64, compressed: u64, data: &[u8]) -> ArchiveEntryMetadata {
        let mut h = Hasher::new();
        h.update(data);
        ArchiveEntryMetadata {
            index: 0,
            name: name.to_string(),
            compressed_size: compressed,
            uncompressed_size: size,
            compression_method: CompressionMethod::Stored,
            crc32: h.finalize(),
            local_header_offset: 0,
            data_offset: 0,
            is_dir: false,
            is_symlink: false,
            external_attributes: 0o100644 << 16,
            general_purpose_flags: 0,
            state: EntryState::Pending,
            is_encrypted: false,
            has_crc32: true,
            is_solid_continuation: false,
            is_split: false,
            unix_mode: Some(0o644),
            reclaimable: false,
            symlink_target: None,
            blake2sp: None,
            header_end_offset: None,
            reclaim_ceiling_offset: None,
        }
    }

    fn default_limits(dest: &Path) -> EntrySinkLimits {
        EntrySinkLimits {
            max_compression_ratio: 100.0,
            max_file_size: None,
            remaining_total_bytes: None,
            enable_sparse: true,
            free_check_path: dest.to_path_buf(),
            archive_free_check_path: None,
            min_free_bytes: None,
            max_disk_overhead: None,
            initial_free_bytes: None,
            initial_archive_free_bytes: None,
            cancel_token: None,
            pause_token: None,
        }
    }

    #[test]
    fn test_safe_entry_sink_blocks_traversal_and_special_paths() {
        let dir = TempDir::new().unwrap();
        let bad_names = [
            "../evil.txt",
            "/etc/passwd",
            "CON.txt",
            "file.txt:ads",
            ".unpackr/manifest.json",
        ];
        for name in bad_names {
            let entry = make_entry(name, 4, 4, b"test");
            let res = prepare_safe_entry(
                &entry,
                dir.path(),
                CollisionPolicy::Fail,
                default_limits(dir.path()),
            );
            assert!(
                matches!(res, Err(ExtractionError::Security { .. })),
                "expected Security error for '{}'",
                name
            );
        }
    }

    #[test]
    fn test_safe_entry_sink_blocks_device_nodes_and_escaping_symlinks() {
        let dir = TempDir::new().unwrap();
        let device_modes = [0o060666u32, 0o020666, 0o010666, 0o140666];
        for mode in device_modes {
            let mut entry = make_entry("devnode", 0, 0, b"");
            entry.external_attributes = mode << 16;
            let res = prepare_safe_entry(
                &entry,
                dir.path(),
                CollisionPolicy::Fail,
                default_limits(dir.path()),
            );
            assert!(
                matches!(res, Err(ExtractionError::ForbiddenDeviceType { .. })),
                "expected ForbiddenDeviceType for mode 0o{:o}",
                mode
            );
        }

        let mut sym = make_entry("sub/escape_link", 11, 11, b"../../etc/x");
        sym.is_symlink = true;
        sym.external_attributes = 0o120777 << 16;
        let prep = prepare_safe_entry(
            &sym,
            dir.path(),
            CollisionPolicy::Fail,
            default_limits(dir.path()),
        )
        .unwrap();
        match prep {
            PreparedEntry::Symlink { target_path } => {
                let err =
                    create_safe_symlink(dir.path(), &sym, target_path, b"../../etc/x").unwrap_err();
                assert!(matches!(err, ExtractionError::Security { .. }));
            }
            _ => panic!("expected PreparedEntry::Symlink"),
        }
    }

    #[cfg(unix)]
    #[test]
    fn test_safe_entry_sink_strips_suid_sgid_world_writable_and_records_blake3() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let payload = b"hello safe rar sink!";
        let mut entry = make_entry(
            "bin/tool",
            payload.len() as u64,
            payload.len() as u64,
            payload,
        );
        entry.external_attributes = 0o106777 << 16; // SUID + SGID + 0o777
        entry.unix_mode = Some(0o6777);

        let PreparedEntry::File { mut sink, handle } = prepare_safe_entry(
            &entry,
            dir.path(),
            CollisionPolicy::Fail,
            default_limits(dir.path()),
        )
        .unwrap() else {
            panic!("expected PreparedEntry::File");
        };

        sink.write_all(payload).unwrap();
        drop(sink);
        let finalized = handle.finalize().unwrap();
        assert_eq!(std::fs::read(&finalized.path).unwrap(), payload);
        assert_eq!(
            finalized.blake3_hex,
            blake3::hash(payload).to_hex().to_string()
        );
        let mode = std::fs::metadata(&finalized.path)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(
            mode & 0o7022,
            0,
            "SUID/SGID/sticky/g+w/o+w must be stripped"
        );
        assert_eq!(mode, 0o755);
    }

    #[test]
    fn test_safe_entry_sink_bomb_ratio_and_live_limits() {
        let dir = TempDir::new().unwrap();

        // 1. Pre-check rejects declared bomb ratio > 100x on > 10 MiB payload
        let big = 20 * 1024 * 1024u64;
        let bomb = make_entry("bomb.bin", big, 1024, b"");
        let res = prepare_safe_entry(
            &bomb,
            dir.path(),
            CollisionPolicy::Fail,
            default_limits(dir.path()),
        );
        assert!(matches!(
            res,
            Err(ExtractionError::SuspiciousCompressionRatio { .. })
        ));

        // 2. Live size / limit checks abort mid-stream and clean up temp file
        let mut live_entry = make_entry("limit.bin", 500, 100, b"");
        live_entry.has_crc32 = false;
        let mut limits_small = default_limits(dir.path());
        limits_small.max_file_size = Some(600);
        limits_small.remaining_total_bytes = Some(400);
        // Pre-check catches remaining_total_bytes (500 > 400)
        assert!(matches!(
            prepare_safe_entry(&live_entry, dir.path(), CollisionPolicy::Fail, limits_small),
            Err(ExtractionError::ResourceLimitExceeded(_))
        ));

        // Live overflow past expected_size aborts write() and cleans temp file
        let mut entry = make_entry("overflow.bin", 10, 10, b"0123456789");
        entry.has_crc32 = false;
        let PreparedEntry::File { mut sink, handle } = prepare_safe_entry(
            &entry,
            dir.path(),
            CollisionPolicy::Fail,
            default_limits(dir.path()),
        )
        .unwrap() else {
            panic!("expected PreparedEntry::File");
        };
        assert!(sink.write_all(b"0123456789X").is_err());
        drop(sink);
        assert!(matches!(
            handle.finalize(),
            Err(ExtractionError::SizeMismatch { .. })
        ));
        assert!(!dir.path().join(".overflow.bin.unpackr_tmp_0").exists());

        // Live cancel token aborts write() and cleans temp file
        let cancel = Arc::new(AtomicBool::new(true));
        let mut cancel_limits = default_limits(dir.path());
        cancel_limits.cancel_token = Some(cancel);
        let entry_c = make_entry("cancel.bin", 4, 4, b"abcd");
        let PreparedEntry::File { mut sink, handle } =
            prepare_safe_entry(&entry_c, dir.path(), CollisionPolicy::Fail, cancel_limits).unwrap()
        else {
            panic!("expected PreparedEntry::File");
        };
        assert!(sink.write_all(b"abcd").is_err());
        drop(sink);
        assert!(matches!(
            handle.finalize(),
            Err(ExtractionError::Archive(_))
        ));
        assert!(!dir.path().join(".cancel.bin.unpackr_tmp_0").exists());

        // Live decompression bomb check when max_compression_ratio triggers at write time
        // (10 MiB + 1 byte written against a tiny compressed_size with high pre-check bypassed via
        // smaller declared size? Wait: instead verify exact live ratio check helper directly).
        assert_eq!(effective_max_compression_ratio(1024, 100.0), 1500.0);
        assert_eq!(
            effective_max_compression_ratio(10 * 1024 * 1024 + 1, 100.0),
            100.0
        );
        // Also verify `has_crc32 = false` skips CRC-32 mismatch while still computing BLAKE3
        let mut no_crc = make_entry("nocrc.bin", 5, 5, b"hello");
        no_crc.has_crc32 = false;
        no_crc.crc32 = 0xDEAD_BEEF;
        let PreparedEntry::File { mut sink, handle } = prepare_safe_entry(
            &no_crc,
            dir.path(),
            CollisionPolicy::Fail,
            default_limits(dir.path()),
        )
        .unwrap() else {
            panic!("expected PreparedEntry::File");
        };
        sink.write_all(b"hello").unwrap();
        drop(sink);
        let fin = handle.finalize().unwrap();
        assert_eq!(fin.blake3_hex, blake3::hash(b"hello").to_hex().to_string());

        // CRC-32 mismatch when has_crc32 = true fails and removes temp file
        let mut bad_crc = make_entry("badcrc.bin", 5, 5, b"hello");
        bad_crc.crc32 = 0x1234_5678;
        let PreparedEntry::File { mut sink, handle } = prepare_safe_entry(
            &bad_crc,
            dir.path(),
            CollisionPolicy::Fail,
            default_limits(dir.path()),
        )
        .unwrap() else {
            panic!("expected PreparedEntry::File");
        };
        sink.write_all(b"hello").unwrap();
        drop(sink);
        assert!(matches!(
            handle.finalize(),
            Err(ExtractionError::CrcMismatch { .. })
        ));
        assert!(!dir.path().join(".badcrc.bin.unpackr_tmp_0").exists());
        assert!(!dir.path().join("badcrc.bin").exists());
    }

    #[test]
    fn test_safe_entry_sink_all_collision_policies() {
        let dir = TempDir::new().unwrap();
        let existing = dir.path().join("doc.txt");
        std::fs::write(&existing, b"old").unwrap();

        let entry = make_entry("doc.txt", 3, 3, b"new");

        // 1. Fail
        assert!(matches!(
            prepare_safe_entry(
                &entry,
                dir.path(),
                CollisionPolicy::Fail,
                default_limits(dir.path()),
            ),
            Err(ExtractionError::DestinationCollision { .. })
        ));

        // 2. Skip
        assert!(matches!(
            prepare_safe_entry(
                &entry,
                dir.path(),
                CollisionPolicy::Skip,
                default_limits(dir.path()),
            )
            .unwrap(),
            PreparedEntry::Skipped { .. }
        ));
        assert_eq!(std::fs::read(&existing).unwrap(), b"old");

        // 3. Rename
        let PreparedEntry::File { mut sink, handle } = prepare_safe_entry(
            &entry,
            dir.path(),
            CollisionPolicy::Rename,
            default_limits(dir.path()),
        )
        .unwrap() else {
            panic!("expected PreparedEntry::File");
        };
        sink.write_all(b"new").unwrap();
        drop(sink);
        let fin = handle.finalize().unwrap();
        assert_ne!(fin.path, existing);
        assert_eq!(std::fs::read(&fin.path).unwrap(), b"new");
        assert_eq!(std::fs::read(&existing).unwrap(), b"old");

        // 4. Overwrite
        let PreparedEntry::File { mut sink, handle } = prepare_safe_entry(
            &entry,
            dir.path(),
            CollisionPolicy::Overwrite,
            default_limits(dir.path()),
        )
        .unwrap() else {
            panic!("expected PreparedEntry::File");
        };
        sink.write_all(b"new").unwrap();
        drop(sink);
        let fin_ov = handle.finalize().unwrap();
        assert_eq!(fin_ov.path, existing);
        assert_eq!(std::fs::read(&existing).unwrap(), b"new");
    }

    #[test]
    fn test_adaptive_io_buffer_bytes_and_pool_reuse() {
        // Default scales up for large sequential entries when RAM is generous
        assert_eq!(
            adaptive_io_buffer_bytes(
                DEFAULT_IO_BUFFER_BYTES,
                Some(8 * 1024 * 1024 * 1024),
                128 * 1024 * 1024
            ),
            8 * 1024 * 1024
        );
        assert_eq!(
            adaptive_io_buffer_bytes(
                DEFAULT_IO_BUFFER_BYTES,
                Some(8 * 1024 * 1024 * 1024),
                512 * 1024 * 1024
            ),
            16 * 1024 * 1024
        );
        // Tight RAM caps buffer size down
        assert_eq!(
            adaptive_io_buffer_bytes(
                DEFAULT_IO_BUFFER_BYTES,
                Some(128 * 1024 * 1024),
                512 * 1024 * 1024
            ),
            1024 * 1024
        );
        assert_eq!(
            adaptive_io_buffer_bytes(
                DEFAULT_IO_BUFFER_BYTES,
                Some(384 * 1024 * 1024),
                512 * 1024 * 1024
            ),
            2 * 1024 * 1024
        );
        // Explicit tiny value stays clamped above MIN_IO_BUFFER_BYTES
        assert_eq!(
            adaptive_io_buffer_bytes(1024, Some(8 * 1024 * 1024 * 1024), 1024),
            MIN_IO_BUFFER_BYTES
        );

        // IoBufferPool grows on demand and reuses allocation without shrinking
        let mut pool = IoBufferPool::new(MIN_IO_BUFFER_BYTES);
        let (in_s, out_s) = pool.slices_mut(MIN_IO_BUFFER_BYTES);
        assert_eq!(in_s.len(), MIN_IO_BUFFER_BYTES);
        assert_eq!(out_s.len(), MIN_IO_BUFFER_BYTES);
        let (in_s2, out_s2) = pool.slices_mut(256 * 1024);
        assert_eq!(in_s2.len(), 256 * 1024);
        assert_eq!(out_s2.len(), 256 * 1024);
        assert!(pool.in_buf.len() >= 256 * 1024);
        let (in_s3, _) = pool.slices_mut(MIN_IO_BUFFER_BYTES);
        assert_eq!(in_s3.len(), MIN_IO_BUFFER_BYTES);
        assert!(pool.in_buf.len() >= 256 * 1024);

        // Capped pool never grows beyond its configured ceiling
        let mut capped = IoBufferPool::new_capped(MIN_IO_BUFFER_BYTES, 256 * 1024);
        let (cin, cout) = capped.slices_mut(16 * 1024 * 1024);
        assert_eq!(cin.len(), 256 * 1024);
        assert_eq!(cout.len(), 256 * 1024);
        assert_eq!(capped.in_buf.len(), 256 * 1024);
    }

    #[test]
    fn test_parse_proc_meminfo_and_available_ram_probe() {
        let sample = "\
MemTotal:       16384000 kB
MemFree:         2048000 kB
MemAvailable:    8192000 kB
Buffers:          512000 kB
";
        assert_eq!(
            parse_proc_meminfo_available(sample),
            Some(8_192_000u64 * 1024)
        );
        assert_eq!(parse_proc_meminfo_available("MemTotal: 1024 kB\n"), None);
        assert_eq!(
            parse_proc_meminfo_available("MemAvailable: nope kB\n"),
            None
        );
        assert_eq!(
            parse_proc_meminfo_available(&format!("MemAvailable: {} kB\n", u64::MAX)),
            None
        );

        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let live = available_ram_bytes();
            assert!(live.is_some_and(|v| v > 0));
            let cached = cached_available_ram_bytes();
            assert!(cached.is_some_and(|v| v > 0));
        }
    }
}
