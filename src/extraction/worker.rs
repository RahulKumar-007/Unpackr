use crc32fast::Hasher;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use crate::archive::ZipEntryMetadata;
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
    /// optionally performing mid-entry progressive hole punching and free-space guardrails.
    pub fn extract_entry_with_options(
        archive_file: &mut File,
        entry: &ZipEntryMetadata,
        dest_root: &Path,
        collision_policy: CollisionPolicy,
        enable_sparse: bool,
        max_compression_ratio: f64,
        mut stream_ctx: Option<&mut StreamReclaimContext<'_>>,
    ) -> Result<WorkerResult, ExtractionError> {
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
            return Ok(WorkerResult::Directory { path: target_path });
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
                Ok(None) => return Ok(WorkerResult::Skipped { path: target_path }),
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

                return Ok(WorkerResult::Extracted {
                    path: resolved_target,
                    uncompressed_bytes: entry.uncompressed_size,
                    sparse_bytes_saved: 0,
                });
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
            Ok(None) => return Ok(WorkerResult::Skipped { path: target_path }),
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
        let extraction_res =
            Self::stream_decompress(archive_file, entry, temp_file, enable_sparse, stream_ctx);

        match extraction_res {
            Ok((bytes_written, sparse_saved)) => {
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

                Ok(WorkerResult::Extracted {
                    path: resolved_target,
                    uncompressed_bytes: bytes_written,
                    sparse_bytes_saved: sparse_saved,
                })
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
    ) -> Result<(u64, u64), ExtractionError> {
        let mut sparse_writer = SparseWriter::new(temp_file, enable_sparse);
        let mut hasher = Hasher::new();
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

        let io_buf_size = stream_ctx
            .as_deref()
            .map(|c| clamp_io_buffer_bytes(c.io_buffer_bytes))
            .unwrap_or(DEFAULT_IO_BUFFER_BYTES);

        let mut decoder = create_decoder(entry.compression_method, &entry.name)?;

        // Unified streaming loop with caller-owned buffers:
        // unread bytes remain strictly inside `in_buf[in_pos..in_len]` and are NEVER
        // counted in `confirmed_consumed`, so mid-entry hole punching is safe for ALL codecs.
        let mut in_buf = vec![0u8; io_buf_size];
        let mut out_buf = vec![0u8; io_buf_size];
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

            let step = decoder.decode(&in_buf[in_pos..in_len], out_buf.as_mut_slice(), eof)?;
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

        Ok((total_uncompressed_bytes, sparse_saved))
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
