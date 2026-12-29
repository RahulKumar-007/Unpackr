use crate::cli::inspect::format_bytes;
use crate::cli::progress::{ProgressMode, ProgressRenderer};
use crate::extraction::{CollisionPolicy, ExtractionEngine, ResumeOptions};
use anyhow::Result;
use std::path::PathBuf;

#[allow(clippy::too_many_arguments)]
pub fn run_resume(
    target: &str,
    destination: Option<PathBuf>,
    archive: Option<PathBuf>,
    retry_failed: bool,
    verify_existing: bool,
    collision: Option<CollisionPolicy>,
    reclaim_archive: bool,
    stream_reclaim: bool,
    min_free_bytes: Option<u64>,
    max_disk_overhead: Option<u64>,
    stream_reclaim_interval: Option<u64>,
    io_buffer_size: Option<u64>,
    entry_order: crate::extraction::EntryOrder,
    allow_sleep: bool,
    delete_archive_after_verify: bool,
    yes: bool,
    max_total_size: Option<u64>,
    max_file_size: Option<u64>,
    max_entries: Option<usize>,
    json: bool,
    progress_json: bool,
    verbose: bool,
    quiet: bool,
) -> Result<()> {
    run_resume_with_password(
        target,
        destination,
        archive,
        retry_failed,
        verify_existing,
        collision,
        reclaim_archive,
        stream_reclaim,
        min_free_bytes,
        max_disk_overhead,
        stream_reclaim_interval,
        io_buffer_size,
        entry_order,
        allow_sleep,
        delete_archive_after_verify,
        yes,
        max_total_size,
        max_file_size,
        max_entries,
        None,
        json,
        progress_json,
        verbose,
        quiet,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn run_resume_with_password(
    target: &str,
    destination: Option<PathBuf>,
    archive: Option<PathBuf>,
    retry_failed: bool,
    verify_existing: bool,
    collision: Option<CollisionPolicy>,
    reclaim_archive: bool,
    stream_reclaim: bool,
    min_free_bytes: Option<u64>,
    max_disk_overhead: Option<u64>,
    stream_reclaim_interval: Option<u64>,
    io_buffer_size: Option<u64>,
    entry_order: crate::extraction::EntryOrder,
    allow_sleep: bool,
    delete_archive_after_verify: bool,
    yes: bool,
    max_total_size: Option<u64>,
    max_file_size: Option<u64>,
    max_entries: Option<usize>,
    password: Option<String>,
    json: bool,
    progress_json: bool,
    verbose: bool,
    quiet: bool,
) -> Result<()> {
    run_resume_with_options(
        target,
        destination,
        archive,
        retry_failed,
        verify_existing,
        collision,
        reclaim_archive,
        crate::reclamation::ReclaimMode::Auto,
        stream_reclaim,
        min_free_bytes,
        max_disk_overhead,
        stream_reclaim_interval,
        io_buffer_size,
        entry_order,
        Vec::new(),
        Vec::new(),
        allow_sleep,
        delete_archive_after_verify,
        yes,
        max_total_size,
        max_file_size,
        max_entries,
        password,
        json,
        progress_json,
        verbose,
        quiet,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn run_resume_with_options(
    target: &str,
    destination: Option<PathBuf>,
    archive: Option<PathBuf>,
    retry_failed: bool,
    verify_existing: bool,
    collision: Option<CollisionPolicy>,
    reclaim_archive: bool,
    reclaim_mode: crate::reclamation::ReclaimMode,
    stream_reclaim: bool,
    min_free_bytes: Option<u64>,
    max_disk_overhead: Option<u64>,
    stream_reclaim_interval: Option<u64>,
    io_buffer_size: Option<u64>,
    entry_order: crate::extraction::EntryOrder,
    include_patterns: Vec<String>,
    exclude_patterns: Vec<String>,
    allow_sleep: bool,
    delete_archive_after_verify: bool,
    yes: bool,
    max_total_size: Option<u64>,
    max_file_size: Option<u64>,
    max_entries: Option<usize>,
    password: Option<String>,
    json: bool,
    progress_json: bool,
    verbose: bool,
    quiet: bool,
) -> Result<()> {
    let collision_policy = collision;

    if reclaim_archive || stream_reclaim {
        let confirm_dest = destination
            .as_deref()
            .unwrap_or_else(|| std::path::Path::new(target));
        let confirm_arch = archive
            .as_deref()
            .unwrap_or_else(|| std::path::Path::new(target));
        if !crate::cli::confirm_destructive_reclaim(
            confirm_arch,
            confirm_dest,
            stream_reclaim,
            min_free_bytes,
            max_disk_overhead,
            yes,
        )? {
            anyhow::bail!("Aborted by user before modifying archive.");
        }
    }

    let options = ResumeOptions {
        destination_override: destination,
        archive_override: archive,
        retry_failed,
        verify_existing,
        collision_policy,
        enable_sparse: true,
        max_compression_ratio: 100.0,
        reclaim_archive,
        verbose,
        quiet: quiet || json || progress_json,
        max_total_size,
        max_file_size,
        max_entries: max_entries.or(Some(crate::extraction::DEFAULT_MAX_ENTRIES)),
        stream_reclaim,
        min_free_bytes,
        max_disk_overhead,
        stream_reclaim_interval_bytes: stream_reclaim_interval
            .unwrap_or(crate::extraction::worker::DEFAULT_STREAM_RECLAIM_INTERVAL_BYTES),
        io_buffer_bytes: io_buffer_size
            .map(|v| v as usize)
            .unwrap_or(crate::extraction::worker::DEFAULT_IO_BUFFER_BYTES),
        allow_sleep,
        delete_archive_after_verify,
        entry_order,
        password,
        reclaim_mode,
        include_patterns,
        exclude_patterns,
        dry_run: false,
    };

    let mut renderer =
        ProgressRenderer::new(ProgressMode::choose(quiet || verbose, json, progress_json));
    let summary = ExtractionEngine::resume_with_progress(target, &options, |p| {
        renderer.render_extraction(&p);
    })?;
    renderer.render_extraction_done(&summary);

    if progress_json {
        return Ok(());
    }

    if json {
        println!("{}", serde_json::to_string_pretty(&summary)?);
        return Ok(());
    }

    println!("================================================================================");
    println!("                           UNPACKR RESUME COMPLETE                              ");
    println!("================================================================================");
    println!("Job ID:               {}", summary.job_id);
    println!("Archive:              {}", summary.archive_path.display());
    println!("Destination:          {}", summary.destination.display());
    println!("Manifest:             {}", summary.manifest_path.display());
    println!("Total Entries:        {}", summary.total_entries);
    println!("Extracted Files:      {}", summary.extracted_files);
    println!("Created Directories:  {}", summary.created_directories);
    println!("Skipped Files:        {}", summary.skipped_files);
    if summary.filtered_out_entries > 0 {
        println!("Filtered Out:         {}", summary.filtered_out_entries);
    }
    println!(
        "Data Written:         {}",
        format_bytes(summary.total_uncompressed_bytes)
    );
    if summary.sparse_bytes_saved > 0 {
        println!(
            "Sparse Space Saved:   {}",
            format_bytes(summary.sparse_bytes_saved)
        );
    }
    if summary.reclaimed_archive_bytes > 0 {
        println!(
            "Archive Reclaimed:    {}",
            format_bytes(summary.reclaimed_archive_bytes)
        );
    }
    println!(
        "Peak Disk Footprint:  {}",
        format_bytes(summary.peak_disk_footprint_bytes)
    );
    if let Some(base) = summary.baseline_free_bytes {
        println!("Baseline Free Space:  {}", format_bytes(base));
    }
    if let Some(min_f) = summary.min_free_bytes_observed {
        println!("Min Free Observed:    {}", format_bytes(min_f));
    }
    if let Some(final_f) = summary.final_free_bytes {
        println!("Final Free Space:     {}", format_bytes(final_f));
    }
    if let Some(peak_ov) = summary.peak_net_overhead_bytes {
        println!("Peak Net Overhead:    {}", format_bytes(peak_ov));
    }
    if let Some(arch_phys) = summary.final_archive_physical_bytes {
        println!("Final Archive Phys:   {}", format_bytes(arch_phys));
    }
    println!(
        "Throughput:           {:.1} MB/s",
        summary.throughput_mb_per_sec
    );
    if summary.archive_deleted {
        println!("Source Archive:       DELETED (verified 0 failures)");
    }
    if let Some(ref hint) = summary.diagnostic_hint {
        println!("Hint:                 {}", hint);
    }
    println!(
        "Duration:             {:.2?} ({:.2}s)",
        summary.duration, summary.elapsed_secs
    );
    println!("================================================================================");

    Ok(())
}
