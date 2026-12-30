//! RAR4/RAR5 extraction orchestration, hole-punching, and intra-entry stream reclamation.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::archive::{
    EntryState, RarArchiveSession, RarEntryDecision, RarPassOutcome, RarStreamOutcome,
};
use crate::extraction::collision::CollisionPolicy;
use crate::extraction::error::ExtractionError;
use crate::extraction::worker::{
    check_disk_space_guardrails, create_safe_symlink, prepare_safe_entry_with_options,
    BoundedSymlinkHandle, BoundedSymlinkWriter, EntrySinkLimits, PreparedEntry,
    SafeEntrySinkHandle, DEFAULT_STREAM_SAFETY_MARGIN_BYTES,
};
use crate::reclamation::{
    get_free_disk_bytes, get_physical_allocated_bytes, merge_byte_range, ArchiveHolePuncher,
};
use crate::state::tracker::StateTracker;

use super::engine::{ExtractionProgress, ExtractionSummary, SelectionMatcher};

pub(super) struct RarProcessParams<'a> {
    pub(super) archive_path: &'a Path,
    pub(super) volumes: &'a [PathBuf],
    pub(super) destination: &'a Path,
    pub(super) manifest_path: &'a Path,
    pub(super) entries: &'a [crate::archive::ArchiveEntryMetadata],
    pub(super) total_uncompressed_archive_size: u64,
    pub(super) total_compressed_archive_size: u64,
    pub(super) collision_policy: CollisionPolicy,
    pub(super) enable_sparse: bool,
    pub(super) max_compression_ratio: f64,
    pub(super) max_file_size: Option<u64>,
    pub(super) max_total_size: Option<u64>,
    pub(super) verbose: bool,
    pub(super) quiet: bool,
    pub(super) start_time: Instant,
    pub(super) initial_archive_phys: u64,
    pub(super) already_extracted_bytes: u64,
    pub(super) already_reclaimed_bytes: u64,
    pub(super) delete_archive_after_verify: bool,
    pub(super) min_free_bytes: Option<u64>,
    pub(super) max_disk_overhead: Option<u64>,
    pub(super) initial_dest_free_bytes: Option<u64>,
    pub(super) initial_archive_free_bytes: Option<u64>,
    pub(super) archive_file_size: u64,
    pub(super) central_directory_offset: u64,
    pub(super) central_directory_size: u64,
    pub(super) initial_reclaimed_ranges: Vec<(u64, u64)>,
    pub(super) cancel_token: Option<Arc<AtomicBool>>,
    pub(super) pause_token: Option<Arc<AtomicBool>>,
    pub(super) has_password: bool,
    pub(super) matcher: &'a SelectionMatcher,
    pub(super) stream_reclaim: bool,
    pub(super) stream_reclaim_interval_bytes: u64,
    pub(super) stream_reclaim_supported: bool,
}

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

pub(super) fn process_rar_entries<F: FnMut(ExtractionProgress)>(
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
