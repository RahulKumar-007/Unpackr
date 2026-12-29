use crate::archive::{
    ArchiveFormat, ArchiveInspection, ArchiveInspector, CompressionMethod, ZipArchiveInspection,
};
use crate::cli::inspect::format_bytes;
use crate::extraction::{sort_entries_by_order, EntryOrder};
use crate::reclamation::{
    check_reclaim_writable, get_free_disk_bytes, get_physical_allocated_bytes,
    get_sparse_granularity, supports_sparse_files,
};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const DEFAULT_RECOMMENDED_MIN_FREE_BYTES: u64 = 5 * 1024 * 1024 * 1024; // 5 GiB
const DEFAULT_STREAM_INTERVAL_BYTES: u64 = 32 * 1024 * 1024; // 32 MiB

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PlanVerdict {
    StandardOk,
    EntryReclaimOk,
    StreamReclaimRequired,
    Infeasible,
    Blocked,
}

impl PlanVerdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            PlanVerdict::StandardOk => "StandardOk",
            PlanVerdict::EntryReclaimOk => "EntryReclaimOk",
            PlanVerdict::StreamReclaimRequired => "StreamReclaimRequired",
            PlanVerdict::Infeasible => "Infeasible",
            PlanVerdict::Blocked => "Blocked",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MethodCounts {
    pub stored: usize,
    pub deflate: usize,
    #[serde(default)]
    pub deflate64: usize,
    #[serde(default)]
    pub bzip2: usize,
    pub zstd: usize,
    #[serde(default)]
    pub rar: usize,
    #[serde(default)]
    pub tar: usize,
    #[serde(default)]
    pub sevenz: usize,
    pub unsupported: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LargestEntryInfo {
    pub name: String,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub method: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntryOrderPeaks {
    pub offset: u64,
    pub smallest_first: u64,
    pub best_ratio: u64,
    pub best_order: EntryOrder,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtractionPlan {
    pub archive_path: PathBuf,
    pub destination: PathBuf,
    pub archive_logical_bytes: u64,
    pub archive_physical_bytes: u64,
    pub is_zip64: bool,
    #[serde(default)]
    pub format: ArchiveFormat,
    #[serde(default)]
    pub is_solid: bool,
    #[serde(default)]
    pub is_multi_volume: bool,
    #[serde(default)]
    pub volume_count: usize,
    #[serde(default)]
    pub has_encrypted_headers: bool,
    #[serde(default = "default_true")]
    pub reclaim_supported: bool,
    #[serde(default = "default_true")]
    pub stream_reclaim_supported: bool,
    #[serde(default)]
    pub tail_truncate_supported: bool,
    #[serde(default)]
    pub reclaim_blocked_reason: Option<String>,
    pub total_entries: usize,
    pub file_count: usize,
    pub dir_count: usize,
    pub total_compressed_bytes: u64,
    pub total_uncompressed_bytes: u64,
    pub net_expansion_bytes: u64,
    pub method_counts: MethodCounts,
    pub unsupported_entries: usize,
    pub encrypted_entries: usize,
    pub data_descriptor_entries: usize,
    pub has_overlapping_entries: bool,
    pub archive_writable_for_reclaim: bool,
    pub archive_writable_error: Option<String>,
    pub dest_sparse_supported: Option<bool>,
    pub archive_sparse_supported: Option<bool>,
    pub sparse_granularity_bytes: u64,
    pub dest_free_bytes: Option<u64>,
    pub archive_free_bytes: Option<u64>,
    pub same_volume: bool,
    pub largest_entry: Option<LargestEntryInfo>,
    pub peak_standard_overhead_bytes: u64,
    pub peak_entry_reclaim_overhead_bytes: u64,
    pub peak_stream_reclaim_overhead_bytes: u64,
    #[serde(default)]
    pub entry_order_peaks: Option<EntryOrderPeaks>,
    pub recommended_min_free_bytes: u64,
    pub verdict: PlanVerdict,
    pub reasons: Vec<String>,
    pub recommended_command: Option<String>,
}

fn canonicalize_best_effort(path: &Path) -> PathBuf {
    if let Ok(c) = path.canonicalize() {
        return c;
    }
    let abs = if path.is_relative() {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    } else {
        path.to_path_buf()
    };
    let mut missing = Vec::new();
    let mut cur = abs.as_path();
    while !cur.exists() {
        if let Some(name) = cur.file_name() {
            missing.push(name.to_os_string());
        } else {
            break;
        }
        match cur.parent() {
            Some(p) if p != cur => cur = p,
            _ => break,
        }
    }
    let mut resolved = cur.canonicalize().unwrap_or_else(|_| cur.to_path_buf());
    for part in missing.into_iter().rev() {
        resolved.push(part);
    }
    resolved
}

fn volume_root(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut root = PathBuf::new();
    for c in path.components() {
        match c {
            Component::Prefix(p) => root.push(p.as_os_str()),
            Component::RootDir => {
                root.push(c.as_os_str());
                break;
            }
            _ => break,
        }
    }
    root
}

fn simulate_entry_list_peak(
    entries: &[crate::archive::ArchiveEntryMetadata],
    granularity: u64,
    stream_interval: u64,
    reclaim_supported: bool,
    stream_reclaim_supported: bool,
    is_solid: bool,
) -> (u64, u64) {
    let gran = granularity.max(1);
    let allow_reclaim = reclaim_supported && !is_solid;
    let allow_stream = allow_reclaim && stream_reclaim_supported;

    let mut entry_cum_extracted = 0u64;
    let mut entry_cum_punched = 0u64;
    let mut peak_entry_reclaim = 0u64;

    let mut stream_cum_delta = 0i128;
    let mut stream_edge_waste = 0u64;
    let mut peak_stream_reclaim = 0u64;

    for e in entries {
        if e.is_dir {
            continue;
        }
        let overhead_before = (entry_cum_extracted.saturating_add(e.uncompressed_size))
            .saturating_sub(entry_cum_punched);
        if overhead_before > peak_entry_reclaim {
            peak_entry_reclaim = overhead_before;
        }
        entry_cum_extracted = entry_cum_extracted.saturating_add(e.uncompressed_size);

        let entry_can_reclaim = allow_reclaim && e.reclaimable;
        let entry_punched = if entry_can_reclaim {
            let clamped_end = match e.reclaim_ceiling_offset {
                Some(ceil) => e.data_end_offset().min(ceil),
                None => e.data_end_offset(),
            };
            let reclaimable_len = clamped_end.saturating_sub(e.data_offset);
            crate::reclamation::puncher::compute_inward_reclaim_range(
                e.data_offset,
                reclaimable_len,
                gran,
            )
            .map(|(_, len)| len)
            .unwrap_or(0)
        } else {
            0
        };
        entry_cum_punched = entry_cum_punched.saturating_add(entry_punched);

        if allow_stream {
            let (delta, edge_rem, in_flight_margin) = if entry_can_reclaim {
                let d = e.uncompressed_size as i128 - e.compressed_size as i128;
                let rem = e.compressed_size.saturating_sub(entry_punched);
                let margin = if e.compressed_size >= stream_interval {
                    stream_interval.min(e.compressed_size)
                } else {
                    e.compressed_size
                };
                (d, rem, margin)
            } else {
                (e.uncompressed_size as i128, 0, 0)
            };
            let prev_base = stream_cum_delta.max(0) as u64;
            let post_delta = (stream_cum_delta + delta).max(0) as u64;
            let entry_peak = prev_base
                .max(post_delta)
                .saturating_add(stream_edge_waste)
                .saturating_add(in_flight_margin);
            if entry_peak > peak_stream_reclaim {
                peak_stream_reclaim = entry_peak;
            }
            stream_cum_delta += delta;
            stream_edge_waste = stream_edge_waste.saturating_add(edge_rem);
        }
    }

    if !allow_stream {
        peak_stream_reclaim = peak_entry_reclaim;
    }

    (peak_entry_reclaim, peak_stream_reclaim)
}

/// Pure simulation helper for peak overhead under standard, entry-level reclaim,
/// and mid-entry streaming reclaim modes.
pub fn simulate_peak_overheads(
    inspection: &ZipArchiveInspection,
    granularity: u64,
    stream_interval: u64,
) -> (u64, u64, u64) {
    let (peak_entry, peak_stream) = simulate_entry_list_peak(
        &inspection.entries,
        granularity,
        stream_interval,
        inspection.reclaim_supported,
        inspection.stream_reclaim_supported,
        inspection.is_solid,
    );
    (inspection.total_uncompressed_size, peak_entry, peak_stream)
}

/// Compares simulated entry-level reclaim peak overhead across all `EntryOrder` strategies.
pub fn compare_entry_order_peaks(
    inspection: &ZipArchiveInspection,
    granularity: u64,
    stream_interval: u64,
) -> EntryOrderPeaks {
    if inspection.is_solid || !inspection.reclaim_supported {
        let (offset, _) = simulate_entry_list_peak(
            &inspection.entries,
            granularity,
            stream_interval,
            inspection.reclaim_supported,
            inspection.stream_reclaim_supported,
            inspection.is_solid,
        );
        return EntryOrderPeaks {
            offset,
            smallest_first: offset,
            best_ratio: offset,
            best_order: EntryOrder::Offset,
        };
    }

    let offset_entries = sort_entries_by_order(&inspection.entries, EntryOrder::Offset);
    let small_entries = sort_entries_by_order(&inspection.entries, EntryOrder::SmallestFirst);
    let ratio_entries = sort_entries_by_order(&inspection.entries, EntryOrder::BestRatio);

    let (offset, _) = simulate_entry_list_peak(
        &offset_entries,
        granularity,
        stream_interval,
        inspection.reclaim_supported,
        inspection.stream_reclaim_supported,
        inspection.is_solid,
    );
    let (smallest_first, _) = simulate_entry_list_peak(
        &small_entries,
        granularity,
        stream_interval,
        inspection.reclaim_supported,
        inspection.stream_reclaim_supported,
        inspection.is_solid,
    );
    let (best_ratio, _) = simulate_entry_list_peak(
        &ratio_entries,
        granularity,
        stream_interval,
        inspection.reclaim_supported,
        inspection.stream_reclaim_supported,
        inspection.is_solid,
    );

    let mut best_order = EntryOrder::Offset;
    let mut best_peak = offset;
    if best_ratio < best_peak {
        best_order = EntryOrder::BestRatio;
        best_peak = best_ratio;
    }
    if smallest_first < best_peak {
        best_order = EntryOrder::SmallestFirst;
    }

    EntryOrderPeaks {
        offset,
        smallest_first,
        best_ratio,
        best_order,
    }
}

#[allow(clippy::too_many_arguments)]
fn build_plan_from_inspection(
    inspection: &ArchiveInspection,
    archive_path: &Path,
    dest_dir: &Path,
    archive_physical_bytes: u64,
    archive_writable_for_reclaim: bool,
    archive_writable_error: Option<String>,
    dest_sparse_supported: Option<bool>,
    archive_sparse_supported: Option<bool>,
    sparse_granularity_bytes: u64,
    dest_free_bytes: Option<u64>,
    archive_free_bytes: Option<u64>,
    same_volume: bool,
    min_free_bytes: Option<u64>,
    has_password: bool,
) -> ExtractionPlan {
    let mut method_counts = MethodCounts {
        stored: 0,
        deflate: 0,
        deflate64: 0,
        bzip2: 0,
        zstd: 0,
        rar: 0,
        tar: 0,
        sevenz: 0,
        unsupported: 0,
    };
    let mut file_count = 0usize;
    let mut dir_count = 0usize;
    let mut encrypted_entries = 0usize;
    let mut data_descriptor_entries = 0usize;
    let mut largest_entry: Option<LargestEntryInfo> = None;

    for e in &inspection.entries {
        if e.is_dir {
            dir_count += 1;
        } else {
            file_count += 1;
        }
        if e.is_encrypted() {
            encrypted_entries += 1;
        }
        if e.has_data_descriptor() {
            data_descriptor_entries += 1;
        }
        match e.compression_method {
            CompressionMethod::Stored => method_counts.stored += 1,
            CompressionMethod::Deflated => method_counts.deflate += 1,
            CompressionMethod::Deflate64 => {
                method_counts.deflate64 += 1;
                if !e.compression_method.is_supported_in_build() {
                    method_counts.unsupported += 1;
                }
            }
            CompressionMethod::BZip2 => {
                method_counts.bzip2 += 1;
                if !e.compression_method.is_supported_in_build() {
                    method_counts.unsupported += 1;
                }
            }
            CompressionMethod::Zstd => {
                method_counts.zstd += 1;
                if !e.compression_method.is_supported_in_build() {
                    method_counts.unsupported += 1;
                }
            }
            CompressionMethod::Unsupported(crate::archive::WINZIP_AES_METHOD) => {
                if !e.compression_method.is_supported_in_build() {
                    method_counts.unsupported += 1;
                }
            }
            CompressionMethod::Unsupported(_) if e.compression_method.is_rar_method() => {
                method_counts.rar += 1;
                if !e.compression_method.is_supported_in_build() {
                    method_counts.unsupported += 1;
                }
            }
            CompressionMethod::Unsupported(_) if e.compression_method.is_tar_method() => {
                method_counts.tar += 1;
                if !e.compression_method.is_supported_in_build() {
                    method_counts.unsupported += 1;
                }
            }
            CompressionMethod::Unsupported(_) if e.compression_method.is_sevenz_method() => {
                method_counts.sevenz += 1;
                if !e.compression_method.is_supported_in_build() {
                    method_counts.unsupported += 1;
                }
            }
            CompressionMethod::Unsupported(_) => method_counts.unsupported += 1,
        }
        if !e.is_dir
            && largest_entry
                .as_ref()
                .map(|l| e.uncompressed_size > l.uncompressed_size)
                .unwrap_or(true)
        {
            largest_entry = Some(LargestEntryInfo {
                name: e.name.clone(),
                compressed_size: e.compressed_size,
                uncompressed_size: e.uncompressed_size,
                method: e.compression_method.as_str().to_string(),
            });
        }
    }

    let net_expansion_bytes = inspection
        .total_uncompressed_size
        .saturating_sub(inspection.total_compressed_size);

    let (
        peak_standard_overhead_bytes,
        peak_entry_reclaim_overhead_bytes,
        peak_stream_reclaim_overhead_bytes,
    ) = simulate_peak_overheads(
        inspection,
        sparse_granularity_bytes,
        DEFAULT_STREAM_INTERVAL_BYTES,
    );
    let entry_order_peaks = compare_entry_order_peaks(
        inspection,
        sparse_granularity_bytes,
        DEFAULT_STREAM_INTERVAL_BYTES,
    );

    let reclaim_allowed =
        inspection.reclaim_supported && !inspection.is_solid && encrypted_entries == 0;
    let stream_reclaim_allowed = reclaim_allowed && inspection.stream_reclaim_supported;
    let tail_truncate_supported = inspection.tail_truncate_supported() && encrypted_entries == 0;
    let effective_blocked_reason = if !inspection.reclaim_supported {
        inspection.reclaim_blocked_reason.clone().or_else(|| {
            Some("archive layout or format does not support in-place reclamation".to_string())
        })
    } else if inspection.is_solid {
        Some("solid archives share compression history across entries; in-place reclamation is forbidden".to_string())
    } else if encrypted_entries > 0 {
        Some("encrypted archives are read-only; in-place reclamation is disabled".to_string())
    } else if inspection.has_overlapping_entries {
        Some("overlapping entry byte ranges forbid in-place reclamation".to_string())
    } else {
        None
    };

    let recommended_min_free_bytes = min_free_bytes.unwrap_or(DEFAULT_RECOMMENDED_MIN_FREE_BYTES);
    let mut reasons = Vec::new();
    let mut verdict = PlanVerdict::StandardOk;

    if method_counts.unsupported > 0 {
        verdict = PlanVerdict::Blocked;
        reasons.push(format!(
            "{} entries use unsupported compression methods",
            method_counts.unsupported
        ));
    }
    if encrypted_entries > 0 {
        let format_supports_password = inspection.format.is_zip()
            || inspection.format.is_rar()
            || inspection.format.is_sevenz();
        if has_password && format_supports_password {
            reasons.push(format!(
                "{} encrypted {} entries (read-only extraction with supplied password; in-place reclamation disabled)",
                encrypted_entries,
                inspection.format.display_name()
            ));
        } else if format_supports_password {
            verdict = PlanVerdict::Blocked;
            reasons.push(format!(
                "{} entries are encrypted (provide --password, --password-stdin, or -P/--prompt-password)",
                encrypted_entries
            ));
        } else {
            verdict = PlanVerdict::Blocked;
            reasons.push(format!(
                "{} entries are encrypted (unsupported)",
                encrypted_entries
            ));
        }
    }

    if verdict != PlanVerdict::Blocked {
        let usable_dest = dest_free_bytes
            .map(|f| f.saturating_sub(recommended_min_free_bytes))
            .unwrap_or(u64::MAX);

        if peak_standard_overhead_bytes <= usable_dest {
            verdict = PlanVerdict::StandardOk;
            reasons.push(
                "Destination has enough free space for non-destructive standard extraction"
                    .to_string(),
            );
            if let Some(ref reason) = effective_blocked_reason {
                reasons.push(format!("In-place reclamation unavailable: {}", reason));
            }
        } else if !reclaim_allowed || inspection.has_overlapping_entries {
            verdict = PlanVerdict::Blocked;
            let detail = effective_blocked_reason
                .clone()
                .unwrap_or_else(|| "overlapping entries forbid in-place reclamation".to_string());
            reasons.push(format!(
                "Insufficient free space for standard extraction, and in-place reclamation is unavailable: {}",
                detail
            ));
        } else if archive_sparse_supported == Some(false) {
            verdict = PlanVerdict::Blocked;
            reasons.push("Insufficient free space for standard extraction, and archive filesystem does not support sparse hole punching".to_string());
        } else if !archive_writable_for_reclaim {
            verdict = PlanVerdict::Blocked;
            reasons.push(format!(
                "Insufficient free space for standard extraction, and archive is not writable for reclamation: {}",
                archive_writable_error.clone().unwrap_or_default()
            ));
        } else if same_volume && peak_entry_reclaim_overhead_bytes <= usable_dest {
            verdict = PlanVerdict::EntryReclaimOk;
            reasons.push("Standard extraction will not fit safely; entry-level --reclaim-archive fits within free space and safety floor".to_string());
        } else if same_volume
            && stream_reclaim_allowed
            && peak_stream_reclaim_overhead_bytes <= usable_dest
        {
            verdict = PlanVerdict::StreamReclaimRequired;
            if inspection.format == ArchiveFormat::Rar5 {
                reasons.push("Entry-level reclamation exceeds free space; mid-entry --reclaim-archive --stream-reclaim fits safely (per-block granularity)".to_string());
            } else {
                reasons.push("Entry-level reclamation exceeds free space; mid-entry --reclaim-archive --stream-reclaim fits safely".to_string());
            }
        } else if !same_volume {
            verdict = PlanVerdict::Infeasible;
            reasons.push("Archive and destination are on different volumes; reclaiming archive does not free space on destination volume".to_string());
        } else if !stream_reclaim_allowed {
            verdict = PlanVerdict::Infeasible;
            reasons.push(format!(
                "Entry-level reclamation needs ~{} peak overhead, exceeding usable free space (~{}) after {} safety floor (mid-entry --stream-reclaim is not supported for {} archives)",
                format_bytes(peak_entry_reclaim_overhead_bytes),
                format_bytes(usable_dest),
                format_bytes(recommended_min_free_bytes),
                inspection.format.display_name()
            ));
        } else {
            verdict = PlanVerdict::Infeasible;
            reasons.push(format!(
                "Even mid-entry stream reclamation needs ~{} peak overhead, exceeding usable free space (~{}) after {} safety floor",
                format_bytes(peak_stream_reclaim_overhead_bytes),
                format_bytes(usable_dest),
                format_bytes(recommended_min_free_bytes)
            ));
        }
    }

    if reclaim_allowed
        && entry_order_peaks.best_order != EntryOrder::Offset
        && matches!(
            verdict,
            PlanVerdict::EntryReclaimOk | PlanVerdict::StreamReclaimRequired
        )
    {
        let (order_flag, best_peak) = match entry_order_peaks.best_order {
            EntryOrder::BestRatio => ("best-ratio", entry_order_peaks.best_ratio),
            EntryOrder::SmallestFirst => ("smallest-first", entry_order_peaks.smallest_first),
            EntryOrder::Offset => ("offset", entry_order_peaks.offset),
        };
        if best_peak < entry_order_peaks.offset {
            reasons.push(format!(
                "Ordering with --entry-order {} lowers entry-level peak from {} to {}",
                order_flag,
                format_bytes(entry_order_peaks.offset),
                format_bytes(best_peak)
            ));
        }
    }

    let arch_s = archive_path.display();
    let dest_s = dest_dir.display();
    let recommended_command = match verdict {
        PlanVerdict::StandardOk => Some(format!(
            "unpackr extract \"{}\" \"{}\" --min-free-bytes {}",
            arch_s, dest_s, recommended_min_free_bytes
        )),
        PlanVerdict::EntryReclaimOk if reclaim_allowed => Some(format!(
            "unpackr extract \"{}\" \"{}\" --reclaim-archive --min-free-bytes {}",
            arch_s, dest_s, recommended_min_free_bytes
        )),
        PlanVerdict::StreamReclaimRequired if stream_reclaim_allowed => Some(format!(
            "unpackr extract \"{}\" \"{}\" --reclaim-archive --stream-reclaim --min-free-bytes {}",
            arch_s, dest_s, recommended_min_free_bytes
        )),
        _ => None,
    };

    let unsupported_entries = method_counts.unsupported;
    ExtractionPlan {
        archive_path: archive_path.to_path_buf(),
        destination: dest_dir.to_path_buf(),
        archive_logical_bytes: inspection.file_size,
        archive_physical_bytes,
        is_zip64: inspection.is_zip64,
        format: inspection.format,
        is_solid: inspection.is_solid,
        is_multi_volume: inspection.is_multi_volume,
        volume_count: inspection.volumes.len(),
        has_encrypted_headers: inspection.has_encrypted_headers,
        reclaim_supported: reclaim_allowed,
        stream_reclaim_supported: stream_reclaim_allowed,
        tail_truncate_supported,
        reclaim_blocked_reason: effective_blocked_reason,
        total_entries: inspection.total_entries,
        file_count,
        dir_count,
        total_compressed_bytes: inspection.total_compressed_size,
        total_uncompressed_bytes: inspection.total_uncompressed_size,
        net_expansion_bytes,
        method_counts,
        unsupported_entries,
        encrypted_entries,
        data_descriptor_entries,
        has_overlapping_entries: inspection.has_overlapping_entries,
        archive_writable_for_reclaim,
        archive_writable_error,
        dest_sparse_supported,
        archive_sparse_supported,
        sparse_granularity_bytes,
        dest_free_bytes,
        archive_free_bytes,
        same_volume,
        largest_entry,
        peak_standard_overhead_bytes,
        peak_entry_reclaim_overhead_bytes,
        peak_stream_reclaim_overhead_bytes,
        entry_order_peaks: Some(entry_order_peaks),
        recommended_min_free_bytes,
        verdict,
        reasons,
        recommended_command,
    }
}

/// Builds a strictly read-only pre-flight extraction plan without modifying archive or destination.
pub fn compute_extraction_plan(
    archive_path: &Path,
    dest_dir: &Path,
    min_free_bytes: Option<u64>,
) -> Result<ExtractionPlan> {
    compute_extraction_plan_with_password(archive_path, dest_dir, min_free_bytes, None)
}

/// Builds a strictly read-only pre-flight extraction plan, passing an optional `password`
/// for encrypted RAR (`-p`/`-hp`) archives. The password is never echoed or stored in the plan.
pub fn compute_extraction_plan_with_password(
    archive_path: &Path,
    dest_dir: &Path,
    min_free_bytes: Option<u64>,
    password: Option<&[u8]>,
) -> Result<ExtractionPlan> {
    let inspection = ArchiveInspector::inspect_with_password(archive_path, password)?;
    let archive_physical_bytes = if inspection.is_multi_volume && !inspection.volumes.is_empty() {
        inspection
            .volumes
            .iter()
            .map(|v| {
                get_physical_allocated_bytes(v)
                    .unwrap_or_else(|_| std::fs::metadata(v).map(|m| m.len()).unwrap_or(0))
            })
            .sum()
    } else {
        get_physical_allocated_bytes(archive_path).unwrap_or(inspection.file_size)
    };

    let (archive_writable_for_reclaim, archive_writable_error) =
        match check_reclaim_writable(archive_path) {
            Ok(()) => (true, None),
            Err(e) => (false, Some(e.to_string())),
        };

    let dest_sparse_supported = supports_sparse_files(dest_dir);
    let archive_sparse_supported = supports_sparse_files(archive_path);
    let sparse_granularity_bytes = get_sparse_granularity(archive_path);
    let dest_free_bytes = get_free_disk_bytes(dest_dir).ok();
    let archive_free_bytes = get_free_disk_bytes(archive_path).ok();

    let abs_dest = canonicalize_best_effort(dest_dir);
    let abs_arch = canonicalize_best_effort(archive_path);
    let same_volume = volume_root(&abs_dest) == volume_root(&abs_arch);

    Ok(build_plan_from_inspection(
        &inspection,
        archive_path,
        dest_dir,
        archive_physical_bytes,
        archive_writable_for_reclaim,
        archive_writable_error,
        dest_sparse_supported,
        archive_sparse_supported,
        sparse_granularity_bytes,
        dest_free_bytes,
        archive_free_bytes,
        same_volume,
        min_free_bytes,
        password.is_some(),
    ))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuickCheckResult {
    pub archive_path: PathBuf,
    pub destination: PathBuf,
    pub format: String,
    pub can_extract: bool,
    pub verdict: PlanVerdict,
    pub mode: String,
    pub summary: String,
    pub archive_bytes: u64,
    pub uncompressed_bytes: u64,
    pub free_bytes: Option<u64>,
    pub same_volume: bool,
    pub required_bytes: u64,
    pub shortfall_bytes: u64,
    pub recommended_command: Option<String>,
    pub reasons: Vec<String>,
}

fn quote_cli_arg(path: &Path) -> String {
    let s = path.display().to_string();
    if s.chars()
        .any(|c| c.is_whitespace() || "\"'\\$`!&;|()<>".contains(c))
    {
        format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
    } else {
        s
    }
}

/// Fast read-only feasibility check answering whether an archive can physically be extracted.
/// Defaults the safety floor to `0` so the check reflects real disk capacity instead of a 5 GiB cap.
pub fn compute_quick_check(
    archive_path: &Path,
    destination: &Path,
    min_free_bytes: Option<u64>,
) -> Result<QuickCheckResult> {
    compute_quick_check_with_password(archive_path, destination, min_free_bytes, None)
}

/// Fast read-only feasibility check, passing an optional `password` for encrypted RAR archives.
pub fn compute_quick_check_with_password(
    archive_path: &Path,
    destination: &Path,
    min_free_bytes: Option<u64>,
    password: Option<&[u8]>,
) -> Result<QuickCheckResult> {
    let floor = min_free_bytes.unwrap_or(0);
    let plan =
        compute_extraction_plan_with_password(archive_path, destination, Some(floor), password)?;

    let format = if plan.format.is_zip() && plan.is_zip64 {
        "Zip64".to_string()
    } else {
        plan.format.display_name().to_string()
    };

    let quoted_archive = quote_cli_arg(&plan.archive_path);
    let quoted_dest = quote_cli_arg(&plan.destination);

    let (can_extract, mode, required_bytes, recommended_command) = match plan.verdict {
        PlanVerdict::StandardOk => (
            true,
            "standard".to_string(),
            plan.peak_standard_overhead_bytes,
            Some(format!(
                "unpackr extract {} {}",
                quoted_archive, quoted_dest
            )),
        ),
        PlanVerdict::EntryReclaimOk => (
            true,
            "entry-reclaim".to_string(),
            plan.peak_entry_reclaim_overhead_bytes,
            Some(format!(
                "unpackr extract --reclaim-archive {} {}",
                quoted_archive, quoted_dest
            )),
        ),
        PlanVerdict::StreamReclaimRequired => (
            true,
            "stream-reclaim".to_string(),
            plan.peak_stream_reclaim_overhead_bytes,
            Some(format!(
                "unpackr extract --reclaim-archive --stream-reclaim {} {}",
                quoted_archive, quoted_dest
            )),
        ),
        PlanVerdict::Infeasible => (
            false,
            "infeasible".to_string(),
            if plan.same_volume && plan.reclaim_supported {
                plan.net_expansion_bytes
            } else {
                plan.peak_standard_overhead_bytes
            },
            None,
        ),
        PlanVerdict::Blocked => (
            false,
            "blocked".to_string(),
            plan.peak_standard_overhead_bytes,
            None,
        ),
    };

    let usable = plan
        .dest_free_bytes
        .map(|f| f.saturating_sub(floor))
        .unwrap_or(0);
    let shortfall_bytes = if can_extract || plan.dest_free_bytes.is_none() {
        0
    } else {
        required_bytes.saturating_sub(usable)
    };

    let summary = match plan.verdict {
        PlanVerdict::StandardOk => "YES — fits with standard extraction".to_string(),
        PlanVerdict::EntryReclaimOk => "YES — fits with --reclaim-archive".to_string(),
        PlanVerdict::StreamReclaimRequired => {
            if plan.format == ArchiveFormat::Rar5 {
                "YES — fits with --reclaim-archive --stream-reclaim (per-block granularity)"
                    .to_string()
            } else {
                "YES — fits with --reclaim-archive --stream-reclaim".to_string()
            }
        }
        PlanVerdict::Blocked => format!(
            "NO — blocked ({})",
            plan.reasons
                .first()
                .map(|s| s.as_str())
                .unwrap_or("archive cannot be extracted")
        ),
        PlanVerdict::Infeasible => {
            if !plan.reclaim_supported {
                let blocked_reason = plan
                    .reclaim_blocked_reason
                    .as_deref()
                    .unwrap_or("in-place reclamation is unavailable");
                format!(
                    "NO — not enough free space (needs ~{}, short by {}; reclaim blocked: {})",
                    format_bytes(required_bytes),
                    format_bytes(shortfall_bytes),
                    blocked_reason
                )
            } else if plan.same_volume && plan.net_expansion_bytes > usable {
                format!(
                    "NO — impossible even after reclaiming the archive (needs {} uncompressed, short by {})",
                    format_bytes(plan.total_uncompressed_bytes),
                    format_bytes(plan.net_expansion_bytes.saturating_sub(usable))
                )
            } else if shortfall_bytes > 0 {
                format!(
                    "NO — not enough free space (needs ~{}, short by {})",
                    format_bytes(required_bytes),
                    format_bytes(shortfall_bytes)
                )
            } else {
                "NO — insufficient disk space".to_string()
            }
        }
    };

    Ok(QuickCheckResult {
        archive_path: plan.archive_path,
        destination: plan.destination,
        format,
        can_extract,
        verdict: plan.verdict,
        mode,
        summary,
        archive_bytes: plan.archive_logical_bytes,
        uncompressed_bytes: plan.total_uncompressed_bytes,
        free_bytes: plan.dest_free_bytes,
        same_volume: plan.same_volume,
        required_bytes,
        shortfall_bytes,
        recommended_command,
        reasons: plan.reasons,
    })
}

pub fn format_check_text(res: &QuickCheckResult) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(out, "{}", res.summary);
    let _ = writeln!(
        out,
        "  Format:       {} | Archive: {} -> Uncompressed: {}",
        res.format,
        format_bytes(res.archive_bytes),
        format_bytes(res.uncompressed_bytes)
    );
    if let Some(free) = res.free_bytes {
        let _ = writeln!(
            out,
            "  Free space:   {} (same volume: {})",
            format_bytes(free),
            if res.same_volume { "yes" } else { "no" }
        );
    }
    if let Some(cmd) = &res.recommended_command {
        let _ = writeln!(out, "  Run:          {}", cmd);
    }
    out
}

pub fn run_check(
    archive_path: &Path,
    destination: Option<PathBuf>,
    min_free_bytes: Option<u64>,
    json: bool,
) -> Result<()> {
    run_check_with_options(archive_path, destination, min_free_bytes, None, json, None)
}

pub fn run_check_with_password(
    archive_path: &Path,
    destination: Option<PathBuf>,
    min_free_bytes: Option<u64>,
    password: Option<&[u8]>,
    json: bool,
) -> Result<()> {
    run_check_with_options(
        archive_path,
        destination,
        min_free_bytes,
        password,
        json,
        None,
    )
}

pub fn run_check_with_options(
    archive_path: &Path,
    destination: Option<PathBuf>,
    min_free_bytes: Option<u64>,
    password: Option<&[u8]>,
    json: bool,
    report_path: Option<&Path>,
) -> Result<()> {
    let dest = destination
        .or_else(|| archive_path.parent().map(|p| p.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."));

    let res = compute_quick_check_with_password(archive_path, &dest, min_free_bytes, password)?;
    let text = format_check_text(&res);

    if let Some(path) = report_path {
        let json_val = serde_json::to_value(&res)?;
        crate::cli::write_report_file(path, json, &json_val, &text)?;
    }

    if json {
        println!("{}", serde_json::to_string_pretty(&res)?);
    } else {
        print!("{}", text);
    }

    if !res.can_extract {
        std::process::exit(1);
    }
    Ok(())
}

pub fn format_plan_text(plan: &ExtractionPlan) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "================================================================================"
    );
    let _ = writeln!(
        out,
        "                         UNPACKR PRE-FLIGHT PLAN                                "
    );
    let _ = writeln!(
        out,
        "================================================================================"
    );
    let _ = writeln!(out, "Archive:              {}", plan.archive_path.display());
    let _ = writeln!(out, "Destination:          {}", plan.destination.display());
    let _ = writeln!(
        out,
        "Archive Size:         {} logical / {} physical",
        format_bytes(plan.archive_logical_bytes),
        format_bytes(plan.archive_physical_bytes)
    );
    let format_label = if plan.format.is_zip() && plan.is_zip64 {
        "Zip64"
    } else {
        plan.format.display_name()
    };
    if plan.format.is_rar() {
        let mv = if plan.is_multi_volume {
            format!("Yes ({} vols)", plan.volume_count)
        } else {
            "No".to_string()
        };
        let _ = writeln!(
            out,
            "Entries:              {} total ({} files, {} dirs) | Format: {} | Solid: {} | Multi-Volume: {}",
            plan.total_entries,
            plan.file_count,
            plan.dir_count,
            format_label,
            if plan.is_solid { "Yes" } else { "No" },
            mv
        );
    } else if plan.format.is_zip() {
        let _ = writeln!(
            out,
            "Entries:              {} total ({} files, {} dirs) | Format: {} | Zip64: {}",
            plan.total_entries,
            plan.file_count,
            plan.dir_count,
            format_label,
            if plan.is_zip64 { "Yes" } else { "No" }
        );
    } else if plan.format.is_sevenz() {
        let _ = writeln!(
            out,
            "Entries:              {} total ({} files, {} dirs) | Format: {} | Solid: {}",
            plan.total_entries,
            plan.file_count,
            plan.dir_count,
            format_label,
            if plan.is_solid { "Yes" } else { "No" }
        );
    } else {
        let _ = writeln!(
            out,
            "Entries:              {} total ({} files, {} dirs) | Format: {} (read-only stream)",
            plan.total_entries, plan.file_count, plan.dir_count, format_label
        );
    }
    let _ = writeln!(
        out,
        "Totals:               {} compressed -> {} uncompressed (net expansion: {})",
        format_bytes(plan.total_compressed_bytes),
        format_bytes(plan.total_uncompressed_bytes),
        format_bytes(plan.net_expansion_bytes)
    );
    let _ = writeln!(
        out,
        "Methods:              Stored={}, Deflate={}, Deflate64={}, BZip2={}, Zstd={}, RAR={}, TAR={}, 7Z={}, Unsupported={}",
        plan.method_counts.stored,
        plan.method_counts.deflate,
        plan.method_counts.deflate64,
        plan.method_counts.bzip2,
        plan.method_counts.zstd,
        plan.method_counts.rar,
        plan.method_counts.tar,
        plan.method_counts.sevenz,
        plan.method_counts.unsupported
    );
    if plan.format.is_rar() || plan.format.is_sevenz() {
        let _ = writeln!(
            out,
            "Flags / Risks:        encrypted={}, enc_headers={}, overlaps={}",
            plan.encrypted_entries,
            if plan.has_encrypted_headers {
                "YES"
            } else {
                "No"
            },
            if plan.has_overlapping_entries {
                "YES"
            } else {
                "No"
            }
        );
    } else if plan.format.is_zip() {
        let _ = writeln!(
            out,
            "Flags / Risks:        encrypted={}, data_desc={}, overlaps={}",
            plan.encrypted_entries,
            plan.data_descriptor_entries,
            if plan.has_overlapping_entries {
                "YES"
            } else {
                "No"
            }
        );
    } else {
        let _ = writeln!(
            out,
            "Flags / Risks:        encrypted={}, read_only_stream=Yes",
            plan.encrypted_entries
        );
    }
    if plan.format.is_zip() {
        let _ = writeln!(
            out,
            "Reclaim Support:      entry={}, stream={}, tail_truncate={}",
            if plan.reclaim_supported { "Yes" } else { "No" },
            if plan.stream_reclaim_supported {
                "Yes"
            } else {
                "No"
            },
            if plan.tail_truncate_supported {
                "Yes"
            } else {
                "No"
            }
        );
    } else if plan.format == ArchiveFormat::Rar5 && plan.stream_reclaim_supported {
        let _ = writeln!(
            out,
            "Reclaim Support:      entry={}, stream=Yes (per-block granularity)",
            if plan.reclaim_supported { "Yes" } else { "No" }
        );
    } else {
        let _ = writeln!(
            out,
            "Reclaim Support:      entry={}, stream={}",
            if plan.reclaim_supported { "Yes" } else { "No" },
            if plan.stream_reclaim_supported {
                "Yes"
            } else {
                "No"
            }
        );
    }
    if let Some(ref reason) = plan.reclaim_blocked_reason {
        let _ = writeln!(out, "Reclaim Blocked:      {}", reason);
    }
    let _ = writeln!(
        out,
        "Reclaim Writable:     {}",
        if plan.archive_writable_for_reclaim {
            "Yes".to_string()
        } else {
            format!(
                "No ({})",
                plan.archive_writable_error
                    .as_deref()
                    .unwrap_or("locked/read-only")
            )
        }
    );
    let _ = writeln!(
        out,
        "Sparse Support:       dest={:?}, archive={:?}, granularity={}",
        plan.dest_sparse_supported,
        plan.archive_sparse_supported,
        format_bytes(plan.sparse_granularity_bytes)
    );
    if let Some(f) = plan.dest_free_bytes {
        let _ = writeln!(
            out,
            "Free Space (dest):    {} (same volume as archive: {})",
            format_bytes(f),
            if plan.same_volume { "Yes" } else { "No" }
        );
    }
    if let Some(ref largest) = plan.largest_entry {
        let _ = writeln!(
            out,
            "Largest Entry:        {} ({} compressed / {} uncompressed, {})",
            largest.name,
            format_bytes(largest.compressed_size),
            format_bytes(largest.uncompressed_size),
            largest.method
        );
    }
    let _ = writeln!(
        out,
        "--------------------------------------------------------------------------------"
    );
    let _ = writeln!(
        out,
        "Peak Standard:        {}",
        format_bytes(plan.peak_standard_overhead_bytes)
    );
    let _ = writeln!(
        out,
        "Peak Entry-Reclaim:   {}",
        format_bytes(plan.peak_entry_reclaim_overhead_bytes)
    );
    if plan.stream_reclaim_supported {
        let suffix = if plan.format == ArchiveFormat::Rar5 {
            " (per-block granularity)"
        } else {
            ""
        };
        let _ = writeln!(
            out,
            "Peak Stream-Reclaim:  {}{}",
            format_bytes(plan.peak_stream_reclaim_overhead_bytes),
            suffix
        );
    } else {
        let _ = writeln!(
            out,
            "Peak Stream-Reclaim:  Not supported for {}",
            plan.format.display_name()
        );
    }
    if let Some(ref peaks) = plan.entry_order_peaks {
        if plan.is_solid {
            let _ = writeln!(
                out,
                "Entry-Order Peaks:    offset only (solid archive; reordering disabled)"
            );
        } else if !plan.reclaim_supported {
            let _ = writeln!(
                out,
                "Entry-Order Peaks:    offset only (reclamation unavailable)"
            );
        } else {
            let _ = writeln!(
                out,
                "Entry-Order Peaks:    offset={}, smallest-first={}, best-ratio={}",
                format_bytes(peaks.offset),
                format_bytes(peaks.smallest_first),
                format_bytes(peaks.best_ratio)
            );
        }
    }
    let _ = writeln!(
        out,
        "Safety Floor:         {}",
        format_bytes(plan.recommended_min_free_bytes)
    );
    let _ = writeln!(
        out,
        "--------------------------------------------------------------------------------"
    );
    let _ = writeln!(out, "Verdict:              {}", plan.verdict.as_str());
    for reason in &plan.reasons {
        let _ = writeln!(out, "  - {}", reason);
    }
    if let Some(ref cmd) = plan.recommended_command {
        let _ = writeln!(out, "Recommended Command:  {}", cmd);
    }
    let _ = writeln!(
        out,
        "================================================================================"
    );
    out
}

pub fn run_plan(
    archive_path: &Path,
    destination: Option<PathBuf>,
    min_free_bytes: Option<u64>,
    json: bool,
) -> Result<()> {
    run_plan_with_options(archive_path, destination, min_free_bytes, None, json, None)
}

pub fn run_plan_with_password(
    archive_path: &Path,
    destination: Option<PathBuf>,
    min_free_bytes: Option<u64>,
    password: Option<&[u8]>,
    json: bool,
) -> Result<()> {
    run_plan_with_options(
        archive_path,
        destination,
        min_free_bytes,
        password,
        json,
        None,
    )
}

pub fn run_plan_with_options(
    archive_path: &Path,
    destination: Option<PathBuf>,
    min_free_bytes: Option<u64>,
    password: Option<&[u8]>,
    json: bool,
    report_path: Option<&Path>,
) -> Result<()> {
    let dest = destination
        .or_else(|| archive_path.parent().map(|p| p.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."));

    let plan =
        compute_extraction_plan_with_password(archive_path, &dest, min_free_bytes, password)?;
    let text = format_plan_text(&plan);

    if let Some(path) = report_path {
        let json_val = serde_json::to_value(&plan)?;
        crate::cli::write_report_file(path, json, &json_val, &text)?;
    }

    if json {
        println!("{}", serde_json::to_string_pretty(&plan)?);
    } else {
        print!("{}", text);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::TempDir;

    fn make_raw_stored_zip(path: &Path, name: &str, flags: u16, data: &[u8]) {
        let mut f = std::fs::File::create(path).unwrap();
        let mut h = crc32fast::Hasher::new();
        h.update(data);
        let crc = h.finalize();
        let nb = name.as_bytes();

        let mut lfh = Vec::new();
        lfh.extend_from_slice(&0x04034b50u32.to_le_bytes());
        lfh.extend_from_slice(&20u16.to_le_bytes());
        lfh.extend_from_slice(&flags.to_le_bytes());
        lfh.extend_from_slice(&0u16.to_le_bytes());
        lfh.extend_from_slice(&0u16.to_le_bytes());
        lfh.extend_from_slice(&0u16.to_le_bytes());
        lfh.extend_from_slice(&crc.to_le_bytes());
        lfh.extend_from_slice(&(data.len() as u32).to_le_bytes());
        lfh.extend_from_slice(&(data.len() as u32).to_le_bytes());
        lfh.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        lfh.extend_from_slice(&0u16.to_le_bytes());
        lfh.extend_from_slice(nb);
        f.write_all(&lfh).unwrap();
        f.write_all(data).unwrap();

        let cd_off = (lfh.len() + data.len()) as u32;
        let mut cd = Vec::new();
        cd.extend_from_slice(&0x02014b50u32.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&flags.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(nb);
        f.write_all(&cd).unwrap();

        let mut eocd = Vec::new();
        eocd.extend_from_slice(&0x06054b50u32.to_le_bytes());
        eocd.extend_from_slice(&0u16.to_le_bytes());
        eocd.extend_from_slice(&0u16.to_le_bytes());
        eocd.extend_from_slice(&1u16.to_le_bytes());
        eocd.extend_from_slice(&1u16.to_le_bytes());
        eocd.extend_from_slice(&(cd.len() as u32).to_le_bytes());
        eocd.extend_from_slice(&cd_off.to_le_bytes());
        eocd.extend_from_slice(&0u16.to_le_bytes());
        f.write_all(&eocd).unwrap();
    }

    #[test]
    fn test_plan_standard_ok_and_blocked_encrypted() {
        let dir = TempDir::new().unwrap();
        let ok_zip = dir.path().join("ok.zip");
        make_raw_stored_zip(&ok_zip, "a.bin", 0, &[1u8; 4096]);
        let plan_ok = compute_extraction_plan(&ok_zip, dir.path(), Some(1024)).unwrap();
        assert_eq!(plan_ok.verdict, PlanVerdict::StandardOk);
        assert_eq!(plan_ok.file_count, 1);
        assert_eq!(plan_ok.method_counts.stored, 1);
        assert!(plan_ok.archive_writable_for_reclaim);

        let enc_zip = dir.path().join("enc.zip");
        make_raw_stored_zip(&enc_zip, "secret.bin", 0x0001, &[2u8; 16]);
        let plan_enc = compute_extraction_plan(&enc_zip, dir.path(), Some(1024)).unwrap();
        assert_eq!(plan_enc.verdict, PlanVerdict::Blocked);
        assert_eq!(plan_enc.encrypted_entries, 1);
    }

    #[test]
    fn test_canonicalize_best_effort_nonexistent_relative() {
        let rel = Path::new("definitely_nonexistent_unpackr_dir_xyz/sub");
        let resolved = canonicalize_best_effort(rel);
        assert!(
            resolved.is_absolute(),
            "expected absolute path, got {:?}",
            resolved
        );
        assert!(!volume_root(&resolved).as_os_str().is_empty());
    }

    #[test]
    fn test_plan_stream_reclaim_required_or_infeasible_floor() {
        let dir = TempDir::new().unwrap();
        let zip_path = dir.path().join("big.zip");
        make_raw_stored_zip(&zip_path, "big.bin", 0, &[3u8; 256 * 1024]);
        let free = get_free_disk_bytes(dir.path()).unwrap();
        // Force usable free space to 0 (strictly below 256 KiB entry size) deterministically.
        let floor = free.saturating_add(1024 * 1024);
        let plan = compute_extraction_plan(&zip_path, dir.path(), Some(floor)).unwrap();
        assert_eq!(plan.verdict, PlanVerdict::Infeasible);
        assert!(plan.recommended_command.is_none());
    }

    #[test]
    fn test_plan_entry_order_peak_comparison() {
        let dir = TempDir::new().unwrap();
        let zip_path = dir.path().join("multi.zip");
        // Build a two-entry zip with a highly compressible large entry before a stored entry
        let mut f = std::fs::File::create(&zip_path).unwrap();
        let big_uncomp = vec![0x42u8; 512 * 1024];
        let mut big_comp = Vec::new();
        {
            use flate2::write::DeflateEncoder;
            use flate2::Compression;
            let mut enc = DeflateEncoder::new(&mut big_comp, Compression::best());
            enc.write_all(&big_uncomp).unwrap();
            enc.finish().unwrap();
        }
        let stored = vec![0x77u8; 256 * 1024];
        let mut cd = Vec::new();
        let mut off = 0u64;
        for (name, method, comp, uncomp) in [
            (
                "big_comp.bin",
                8u16,
                big_comp.as_slice(),
                big_uncomp.as_slice(),
            ),
            ("stored.bin", 0u16, stored.as_slice(), stored.as_slice()),
        ] {
            let mut h = crc32fast::Hasher::new();
            h.update(uncomp);
            let crc = h.finalize();
            let nb = name.as_bytes();
            let mut lfh = Vec::new();
            lfh.extend_from_slice(&0x04034b50u32.to_le_bytes());
            lfh.extend_from_slice(&20u16.to_le_bytes());
            lfh.extend_from_slice(&0u16.to_le_bytes());
            lfh.extend_from_slice(&method.to_le_bytes());
            lfh.extend_from_slice(&0u32.to_le_bytes());
            lfh.extend_from_slice(&crc.to_le_bytes());
            lfh.extend_from_slice(&(comp.len() as u32).to_le_bytes());
            lfh.extend_from_slice(&(uncomp.len() as u32).to_le_bytes());
            lfh.extend_from_slice(&(nb.len() as u16).to_le_bytes());
            lfh.extend_from_slice(&0u16.to_le_bytes());
            lfh.extend_from_slice(nb);
            f.write_all(&lfh).unwrap();
            f.write_all(comp).unwrap();

            cd.extend_from_slice(&0x02014b50u32.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&method.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&crc.to_le_bytes());
            cd.extend_from_slice(&(comp.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(uncomp.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(nb.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&(off as u32).to_le_bytes());
            cd.extend_from_slice(nb);
            off += (lfh.len() + comp.len()) as u64;
        }
        let cd_len = cd.len() as u32;
        f.write_all(&cd).unwrap();
        let mut eocd = Vec::new();
        eocd.extend_from_slice(&0x06054b50u32.to_le_bytes());
        eocd.extend_from_slice(&0u32.to_le_bytes());
        eocd.extend_from_slice(&2u16.to_le_bytes());
        eocd.extend_from_slice(&2u16.to_le_bytes());
        eocd.extend_from_slice(&cd_len.to_le_bytes());
        eocd.extend_from_slice(&(off as u32).to_le_bytes());
        eocd.extend_from_slice(&0u16.to_le_bytes());
        f.write_all(&eocd).unwrap();

        let insp = ArchiveInspector::inspect(&zip_path).unwrap();
        let peaks = compare_entry_order_peaks(&insp, 65_536, 32 * 1024 * 1024);
        assert!(
            peaks.best_ratio <= peaks.offset,
            "expected best_ratio ({}) <= offset ({})",
            peaks.best_ratio,
            peaks.offset
        );
        assert!(peaks.smallest_first <= peaks.offset);
    }

    fn make_synthetic_entry(
        name: &str,
        method: CompressionMethod,
        compressed_size: u64,
        uncompressed_size: u64,
        data_offset: u64,
        reclaimable: bool,
        reclaim_ceiling_offset: Option<u64>,
    ) -> crate::archive::ArchiveEntryMetadata {
        crate::archive::ArchiveEntryMetadata {
            index: 0,
            name: name.to_string(),
            compressed_size,
            uncompressed_size,
            compression_method: method,
            crc32: 0,
            local_header_offset: data_offset.saturating_sub(32),
            data_offset,
            is_dir: false,
            is_symlink: false,
            external_attributes: 0,
            general_purpose_flags: 0,
            state: crate::archive::EntryState::Pending,
            is_encrypted: false,
            has_crc32: true,
            is_solid_continuation: false,
            is_split: false,
            unix_mode: None,
            reclaimable,
            symlink_target: None,
            blake2sp: None,
            header_end_offset: Some(data_offset),
            reclaim_ceiling_offset,
        }
    }

    #[test]
    fn test_plan_solid_rar_forbids_reclaim_and_reordering() {
        let mut entries = vec![
            make_synthetic_entry(
                "a_big_comp.bin",
                CompressionMethod::from_rar5_method(3),
                128 * 1024,
                512 * 1024,
                64,
                false,
                None,
            ),
            make_synthetic_entry(
                "b_small.bin",
                CompressionMethod::from_rar5_method(3),
                256 * 1024,
                256 * 1024,
                200 * 1024,
                false,
                None,
            ),
        ];
        for (i, e) in entries.iter_mut().enumerate() {
            e.index = i;
        }
        let total = 768 * 1024;
        let insp = ArchiveInspection {
            path: PathBuf::from("solid.rar"),
            file_size: 500 * 1024,
            identity: "solid-id".to_string(),
            total_entries: entries.len(),
            total_uncompressed_size: total,
            total_compressed_size: 384 * 1024,
            central_directory_offset: 500 * 1024,
            central_directory_size: 0,
            is_zip64: false,
            has_overlapping_entries: false,
            entries,
            format: ArchiveFormat::Rar5,
            is_solid: true,
            is_multi_volume: false,
            has_encrypted_headers: false,
            reclaim_supported: false,
            stream_reclaim_supported: false,
            reclaim_blocked_reason: Some("solid RAR5 archive".to_string()),
            volumes: vec![PathBuf::from("solid.rar")],
            reclaim_ceiling_offset: Some(500 * 1024),
        };

        let (std_p, entry_p, stream_p) = simulate_peak_overheads(&insp, 4096, 64 * 1024);
        assert_eq!(std_p, total);
        assert_eq!(entry_p, total);
        assert_eq!(stream_p, total);

        let order_peaks = compare_entry_order_peaks(&insp, 4096, 64 * 1024);
        assert_eq!(order_peaks.best_order, EntryOrder::Offset);
        assert_eq!(order_peaks.offset, total);
        assert_eq!(order_peaks.smallest_first, total);
        assert_eq!(order_peaks.best_ratio, total);

        // Tight space: must be Blocked with reclaim_blocked_reason and no command.
        let plan_blocked = build_plan_from_inspection(
            &insp,
            Path::new("solid.rar"),
            Path::new("."),
            500 * 1024,
            true,
            None,
            Some(true),
            Some(true),
            4096,
            Some(256 * 1024),
            Some(256 * 1024),
            true,
            Some(0),
            false,
        );
        assert_eq!(plan_blocked.verdict, PlanVerdict::Blocked);
        assert!(plan_blocked.recommended_command.is_none());
        assert_eq!(plan_blocked.method_counts.rar, 2);
        assert_eq!(
            plan_blocked.method_counts.unsupported,
            if cfg!(feature = "rar") { 0 } else { 2 }
        );
        assert_eq!(
            plan_blocked.reclaim_blocked_reason.as_deref(),
            Some("solid RAR5 archive")
        );
        if cfg!(feature = "rar") {
            assert!(plan_blocked
                .reasons
                .iter()
                .any(|r| r.contains("solid RAR5 archive")));
        } else {
            assert!(plan_blocked
                .reasons
                .iter()
                .any(|r| r.contains("unsupported compression methods")));
        }
    }

    #[test]
    fn test_plan_nonsolid_rar_respects_reclaimable_and_no_stream_reclaim() {
        let mut entries = vec![
            make_synthetic_entry(
                "first.bin",
                CompressionMethod::from_rar5_method(3),
                512 * 1024,
                512 * 1024,
                4096,
                true,
                Some(4096 + 512 * 1024),
            ),
            make_synthetic_entry(
                "second_non_reclaim.bin",
                CompressionMethod::Stored,
                256 * 1024,
                256 * 1024,
                600 * 1024,
                false,
                Some(600 * 1024 + 256 * 1024),
            ),
            make_synthetic_entry(
                "third.bin",
                CompressionMethod::from_rar5_method(3),
                256 * 1024,
                256 * 1024,
                900 * 1024,
                true,
                Some(900 * 1024 + 128 * 1024),
            ),
        ];
        for (i, e) in entries.iter_mut().enumerate() {
            e.index = i;
        }
        let insp = ArchiveInspection {
            path: PathBuf::from("nonsolid.rar"),
            file_size: 1_200 * 1024,
            identity: "nonsolid-id".to_string(),
            total_entries: entries.len(),
            total_uncompressed_size: 1024 * 1024,
            total_compressed_size: 1024 * 1024,
            central_directory_offset: 1_200 * 1024,
            central_directory_size: 0,
            is_zip64: false,
            has_overlapping_entries: false,
            entries,
            format: ArchiveFormat::Rar5,
            is_solid: false,
            is_multi_volume: false,
            has_encrypted_headers: false,
            reclaim_supported: true,
            stream_reclaim_supported: false,
            reclaim_blocked_reason: None,
            volumes: vec![PathBuf::from("nonsolid.rar")],
            reclaim_ceiling_offset: Some(1_200 * 1024),
        };

        // Entry 0 (512K) punched -> Entry 1 (256K) peak 256K, NOT punched -> Entry 2 (256K) peak 512K.
        let (std_p, entry_p, stream_p) = simulate_peak_overheads(&insp, 4096, 64 * 1024);
        assert_eq!(std_p, 1024 * 1024);
        assert_eq!(entry_p, 512 * 1024);
        assert_eq!(stream_p, entry_p);

        if cfg!(feature = "rar") {
            // Fits with entry-level reclaim (600K free >= 512K entry peak, < 1024K standard).
            let plan_entry = build_plan_from_inspection(
                &insp,
                Path::new("nonsolid.rar"),
                Path::new("."),
                1_200 * 1024,
                true,
                None,
                Some(true),
                Some(true),
                4096,
                Some(600 * 1024),
                Some(600 * 1024),
                true,
                Some(0),
                false,
            );
            assert_eq!(plan_entry.verdict, PlanVerdict::EntryReclaimOk);
            let cmd = plan_entry.recommended_command.unwrap();
            assert!(cmd.contains("--reclaim-archive"));
            assert!(!cmd.contains("--stream-reclaim"));

            // Exceeds entry-level peak (400K < 512K): must be Infeasible, never StreamReclaimRequired.
            let plan_infeasible = build_plan_from_inspection(
                &insp,
                Path::new("nonsolid.rar"),
                Path::new("."),
                1_200 * 1024,
                true,
                None,
                Some(true),
                Some(true),
                4096,
                Some(400 * 1024),
                Some(400 * 1024),
                true,
                Some(0),
                false,
            );
            assert_eq!(plan_infeasible.verdict, PlanVerdict::Infeasible);
            assert!(plan_infeasible.recommended_command.is_none());
            assert!(plan_infeasible
                .reasons
                .iter()
                .any(|r| r.contains("not supported for RAR5")));
        }
    }

    #[test]
    fn test_quote_cli_arg_and_quick_check() {
        assert_eq!(quote_cli_arg(Path::new("/tmp/plain.rar")), "/tmp/plain.rar");
        assert_eq!(
            quote_cli_arg(Path::new("/tmp/My Game/part 1.rar")),
            "\"/tmp/My Game/part 1.rar\""
        );
        assert_eq!(
            quote_cli_arg(Path::new("/tmp/a\"b.zip")),
            "\"/tmp/a\\\"b.zip\""
        );

        let dir = TempDir::new().unwrap();
        let spaced = dir.path().join("my test archive.zip");
        make_raw_stored_zip(&spaced, "a.bin", 0, b"hello quick check world");

        let ok = compute_quick_check(&spaced, dir.path(), Some(0)).unwrap();
        assert!(ok.can_extract);
        assert_eq!(ok.verdict, PlanVerdict::StandardOk);
        assert_eq!(ok.shortfall_bytes, 0);
        assert!(ok.summary.starts_with("YES"));
        let cmd = ok.recommended_command.unwrap();
        assert!(cmd.contains('"'));
        assert!(cmd.contains("my test archive.zip"));

        let enc = dir.path().join("locked.zip");
        make_raw_stored_zip(&enc, "secret.bin", 0x0001, b"secret");
        let blocked = compute_quick_check(&enc, dir.path(), Some(0)).unwrap();
        assert!(!blocked.can_extract);
        assert_eq!(blocked.verdict, PlanVerdict::Blocked);
        assert!(blocked.summary.starts_with("NO"));
        assert!(blocked.recommended_command.is_none());
    }

    #[test]
    fn test_plan_encrypted_zip_with_password_is_standard_ok_readonly() {
        let dir = TempDir::new().unwrap();
        let enc_zip = dir.path().join("enc_pw.zip");
        make_raw_stored_zip(&enc_zip, "secret.bin", 0x0001, &[5u8; 256]);

        let blocked =
            compute_extraction_plan_with_password(&enc_zip, dir.path(), Some(0), None).unwrap();
        assert_eq!(blocked.verdict, PlanVerdict::Blocked);
        assert!(blocked
            .reasons
            .iter()
            .any(|r| r.contains("--password-stdin")));

        let pw = b"top-secret-password-never-echo";
        let ok =
            compute_extraction_plan_with_password(&enc_zip, dir.path(), Some(0), Some(pw)).unwrap();
        assert_eq!(ok.verdict, PlanVerdict::StandardOk);
        assert!(!ok.reclaim_supported);
        assert!(!ok.stream_reclaim_supported);
        assert!(!ok.tail_truncate_supported);
        let text = format_plan_text(&ok);
        assert!(text.contains("tail_truncate=No"));
        assert!(!text.contains("top-secret-password-never-echo"));
        let json = serde_json::to_string(&ok).unwrap();
        assert!(!json.contains("top-secret-password-never-echo"));
    }

    #[test]
    fn test_plan_tar_and_sevenz_method_counts_and_readonly() {
        let tar_entry = make_synthetic_entry(
            "archive.bin",
            CompressionMethod::from_tar_format(ArchiveFormat::TarGz),
            100,
            1024,
            0,
            false,
            None,
        );
        let tar_insp = ArchiveInspection {
            path: PathBuf::from("data.tar.gz"),
            file_size: 100,
            identity: "tar-id".to_string(),
            total_entries: 1,
            total_uncompressed_size: 1024,
            total_compressed_size: 100,
            central_directory_offset: 100,
            central_directory_size: 0,
            is_zip64: false,
            has_overlapping_entries: false,
            entries: vec![tar_entry],
            format: ArchiveFormat::TarGz,
            is_solid: false,
            is_multi_volume: false,
            has_encrypted_headers: false,
            reclaim_supported: false,
            stream_reclaim_supported: false,
            reclaim_blocked_reason: Some("TAR streams are read-only".to_string()),
            volumes: vec![PathBuf::from("data.tar.gz")],
            reclaim_ceiling_offset: None,
        };
        let tar_plan = build_plan_from_inspection(
            &tar_insp,
            Path::new("data.tar.gz"),
            Path::new("."),
            100,
            true,
            None,
            Some(true),
            Some(true),
            4096,
            Some(64 * 1024),
            Some(64 * 1024),
            true,
            Some(0),
            false,
        );
        assert_eq!(tar_plan.method_counts.tar, 1);
        assert_eq!(tar_plan.method_counts.sevenz, 0);
        assert!(!tar_plan.reclaim_supported);
        assert!(!tar_plan.tail_truncate_supported);
        if cfg!(feature = "tar") {
            assert_eq!(tar_plan.verdict, PlanVerdict::StandardOk);
        }
        let tar_text = format_plan_text(&tar_plan);
        assert!(tar_text.contains("TAR=1"));
        assert!(tar_text.contains("TAR.GZ"));
        assert!(tar_text.contains("read-only stream"));

        let sz_entry = make_synthetic_entry(
            "payload.bin",
            CompressionMethod::from_sevenz_method("LZMA2"),
            200,
            2048,
            0,
            false,
            None,
        );
        let sz_insp = ArchiveInspection {
            path: PathBuf::from("data.7z"),
            file_size: 200,
            identity: "sz-id".to_string(),
            total_entries: 1,
            total_uncompressed_size: 2048,
            total_compressed_size: 200,
            central_directory_offset: 200,
            central_directory_size: 0,
            is_zip64: false,
            has_overlapping_entries: false,
            entries: vec![sz_entry],
            format: ArchiveFormat::SevenZ,
            is_solid: true,
            is_multi_volume: false,
            has_encrypted_headers: false,
            reclaim_supported: false,
            stream_reclaim_supported: false,
            reclaim_blocked_reason: Some("7Z archives are read-only".to_string()),
            volumes: vec![PathBuf::from("data.7z")],
            reclaim_ceiling_offset: None,
        };
        let sz_plan = build_plan_from_inspection(
            &sz_insp,
            Path::new("data.7z"),
            Path::new("."),
            200,
            true,
            None,
            Some(true),
            Some(true),
            4096,
            Some(64 * 1024),
            Some(64 * 1024),
            true,
            Some(0),
            false,
        );
        assert_eq!(sz_plan.method_counts.sevenz, 1);
        assert_eq!(sz_plan.method_counts.tar, 0);
        if cfg!(feature = "sevenz") {
            assert_eq!(sz_plan.verdict, PlanVerdict::StandardOk);
        }
        assert!(format_plan_text(&sz_plan).contains("7Z=1"));
    }

    #[test]
    fn test_plan_rar5_nonsolid_stream_reclaim_per_block() {
        let comp = 64 * 1024 * 1024u64;
        let uncomp = 96 * 1024 * 1024u64;
        let entry = make_synthetic_entry(
            "huge.bin",
            CompressionMethod::from_rar5_method(3),
            comp,
            uncomp,
            4096,
            true,
            Some(4096 + comp),
        );
        let insp = ArchiveInspection {
            path: PathBuf::from("stream.rar"),
            file_size: comp + 4096,
            identity: "rar5-stream-id".to_string(),
            total_entries: 1,
            total_uncompressed_size: uncomp,
            total_compressed_size: comp,
            central_directory_offset: comp + 4096,
            central_directory_size: 0,
            is_zip64: false,
            has_overlapping_entries: false,
            entries: vec![entry],
            format: ArchiveFormat::Rar5,
            is_solid: false,
            is_multi_volume: false,
            has_encrypted_headers: false,
            reclaim_supported: true,
            stream_reclaim_supported: true,
            reclaim_blocked_reason: None,
            volumes: vec![PathBuf::from("stream.rar")],
            reclaim_ceiling_offset: Some(comp + 4096),
        };
        let plan = build_plan_from_inspection(
            &insp,
            Path::new("stream.rar"),
            Path::new("."),
            comp + 4096,
            true,
            None,
            Some(true),
            Some(true),
            4096,
            Some(80 * 1024 * 1024),
            Some(80 * 1024 * 1024),
            true,
            Some(0),
            false,
        );
        if cfg!(feature = "rar") {
            assert!(plan.stream_reclaim_supported);
            assert_eq!(plan.verdict, PlanVerdict::StreamReclaimRequired);
            let text = format_plan_text(&plan);
            assert!(text.contains("per-block granularity"));
        }
    }

    #[test]
    fn test_plan_zip_tail_truncate_and_report_export() {
        let dir = TempDir::new().unwrap();
        let zip_path = dir.path().join("plain.zip");
        make_raw_stored_zip(&zip_path, "hello.bin", 0, b"hello tail truncate");

        let plan = compute_extraction_plan(&zip_path, dir.path(), Some(0)).unwrap();
        assert!(plan.tail_truncate_supported);
        let text = format_plan_text(&plan);
        assert!(text.contains("tail_truncate=Yes"));

        let report_txt = dir.path().join("reports/plan.txt");
        run_plan_with_options(
            &zip_path,
            Some(dir.path().to_path_buf()),
            Some(0),
            None,
            false,
            Some(&report_txt),
        )
        .unwrap();
        assert!(std::fs::read_to_string(&report_txt)
            .unwrap()
            .contains("UNPACKR PRE-FLIGHT PLAN"));

        let report_json = dir.path().join("reports/check.json");
        run_check_with_options(
            &zip_path,
            Some(dir.path().to_path_buf()),
            Some(0),
            None,
            false,
            Some(&report_json),
        )
        .unwrap();
        let parsed: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&report_json).unwrap()).unwrap();
        assert_eq!(parsed["can_extract"], true);
    }

    #[test]
    fn test_plan_winzip_aes_method_99_supported_when_feature_enabled() {
        let mut entry = make_synthetic_entry(
            "aes.bin",
            CompressionMethod::Unsupported(crate::archive::WINZIP_AES_METHOD),
            128,
            100,
            64,
            false,
            None,
        );
        entry.is_encrypted = true;
        entry.has_crc32 = false;
        let insp = ArchiveInspection {
            path: PathBuf::from("aes.zip"),
            file_size: 256,
            identity: "aes-id".to_string(),
            total_entries: 1,
            total_uncompressed_size: 100,
            total_compressed_size: 128,
            central_directory_offset: 200,
            central_directory_size: 56,
            is_zip64: false,
            has_overlapping_entries: false,
            entries: vec![entry],
            format: ArchiveFormat::Zip,
            is_solid: false,
            is_multi_volume: false,
            has_encrypted_headers: false,
            reclaim_supported: true,
            stream_reclaim_supported: true,
            reclaim_blocked_reason: None,
            volumes: vec![PathBuf::from("aes.zip")],
            reclaim_ceiling_offset: None,
        };
        let plan = build_plan_from_inspection(
            &insp,
            Path::new("aes.zip"),
            Path::new("."),
            256,
            true,
            None,
            Some(true),
            Some(true),
            4096,
            Some(64 * 1024),
            Some(64 * 1024),
            true,
            Some(0),
            true,
        );
        if cfg!(feature = "zip-aes") {
            assert_eq!(plan.method_counts.unsupported, 0);
            assert_eq!(plan.verdict, PlanVerdict::StandardOk);
            assert!(!plan.reclaim_supported);
            assert!(!plan.tail_truncate_supported);
        } else {
            assert_eq!(plan.method_counts.unsupported, 1);
            assert_eq!(plan.verdict, PlanVerdict::Blocked);
        }
    }
}
