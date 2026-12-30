//! Extraction preflight validation, reclaim mode resolution, and dry-run simulation.

use std::path::{Path, PathBuf};
use std::time::Instant;

use crate::archive::ArchiveInspection;
use crate::extraction::collision::CollisionPolicy;
use crate::extraction::error::ExtractionError;
use crate::extraction::worker::effective_max_compression_ratio;
use crate::reclamation::{
    get_free_disk_bytes, get_physical_allocated_bytes, supports_sparse_files, ReclaimMode,
};
use crate::security::{
    check_forbidden_device_type, check_symlink_traversal, resolve_safe_dest, sanitize_entry_path,
};

use super::engine::{ExtractionSummary, SelectionMatcher};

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
pub(super) fn validate_extraction_preflight(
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
pub(super) fn run_dry_run(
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
