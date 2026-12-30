use anyhow::Result;
use clap::Parser;
use std::io::IsTerminal;
use unpackr::cli::{Cli, Commands};

fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Some(Commands::Ui { archive }) => {
            unpackr::gui::run_gui(archive)?;
        }
        None => {
            unpackr::gui::run_gui(None)?;
        }
        Some(Commands::Inspect {
            archive,
            password,
            password_stdin,
            prompt_password,
            json,
            limit,
        }) => {
            let resolved_pw =
                unpackr::cli::resolve_password(password, password_stdin, prompt_password)?;
            let limit_opt = if limit == 0 { None } else { Some(limit) };
            unpackr::cli::inspect::run_inspect_with_password(
                &archive,
                json,
                limit_opt,
                resolved_pw.as_deref().map(str::as_bytes),
            )?;
        }
        Some(Commands::Check {
            archive,
            destination,
            min_free_bytes,
            password,
            password_stdin,
            prompt_password,
            report,
            json,
        }) => {
            let resolved_pw =
                unpackr::cli::resolve_password(password, password_stdin, prompt_password)?;
            unpackr::cli::plan::run_check_with_options(
                &archive,
                destination,
                min_free_bytes,
                resolved_pw.as_deref().map(str::as_bytes),
                json,
                report.as_deref(),
            )?;
        }
        Some(Commands::Plan {
            archive,
            destination,
            min_free_bytes,
            password,
            password_stdin,
            prompt_password,
            report,
            json,
        }) => {
            let resolved_pw =
                unpackr::cli::resolve_password(password, password_stdin, prompt_password)?;
            unpackr::cli::plan::run_plan_with_options(
                &archive,
                destination,
                min_free_bytes,
                resolved_pw.as_deref().map(str::as_bytes),
                json,
                report.as_deref(),
            )?;
        }
        Some(Commands::Extract {
            archive,
            destination,
            collision,
            no_sparse,
            max_ratio,
            reclaim_archive,
            reclaim_mode,
            stream_reclaim,
            min_free_bytes,
            max_disk_overhead,
            stream_reclaim_interval,
            io_buffer_size,
            entry_order,
            include,
            exclude,
            dry_run,
            fast_verify,
            allow_sleep,
            delete_archive_after_verify,
            yes,
            max_total_size,
            max_file_size,
            max_entries,
            state_dir,
            password,
            password_stdin,
            prompt_password,
            json,
            progress_json,
        }) => {
            let resolved_pw =
                unpackr::cli::resolve_password(password, password_stdin, prompt_password)?;
            if !dry_run
                && (reclaim_archive || stream_reclaim)
                && !unpackr::cli::confirm_destructive_reclaim(
                    &archive,
                    &destination,
                    stream_reclaim,
                    min_free_bytes,
                    max_disk_overhead,
                    yes,
                )?
            {
                anyhow::bail!("Aborted by user before modifying archive.");
            }

            let collision_policy = collision;
            let options = unpackr::extraction::ExtractionOptions {
                destination: destination.clone(),
                collision_policy,
                enable_sparse: !no_sparse,
                max_compression_ratio: max_ratio,
                reclaim_archive,
                state_dir,
                verbose: cli.verbose,
                quiet: cli.quiet || json || progress_json,
                max_total_size,
                max_file_size,
                max_entries: max_entries.or(Some(unpackr::extraction::DEFAULT_MAX_ENTRIES)),
                stream_reclaim,
                min_free_bytes,
                max_disk_overhead,
                stream_reclaim_interval_bytes: stream_reclaim_interval
                    .unwrap_or(unpackr::extraction::worker::DEFAULT_STREAM_RECLAIM_INTERVAL_BYTES),
                io_buffer_bytes: io_buffer_size
                    .map(|v| v as usize)
                    .unwrap_or(unpackr::extraction::worker::DEFAULT_IO_BUFFER_BYTES),
                allow_sleep,
                delete_archive_after_verify,
                entry_order,
                password: resolved_pw,
                reclaim_mode: reclaim_mode.into(),
                include_patterns: include,
                exclude_patterns: exclude,
                dry_run,
                fast_verify,
            };

            let mut renderer = unpackr::cli::progress::ProgressRenderer::new(
                unpackr::cli::progress::ProgressMode::choose(
                    cli.quiet || cli.verbose || dry_run,
                    json,
                    progress_json,
                ),
            );
            let summary = unpackr::extraction::ExtractionEngine::extract_with_progress(
                &archive,
                &options,
                |p| renderer.render_extraction(&p),
            )?;
            renderer.render_extraction_done(&summary);

            if progress_json {
                // stdout already contains clean JSONL stream + final complete event
            } else if json {
                println!("{}", serde_json::to_string_pretty(&summary)?);
            } else if summary.dry_run {
                println!("================================================================================");
                println!("                        [DRY RUN] UNPACKR EXTRACTION PLAN                       ");
                println!("================================================================================");
                println!("Archive:              {}", summary.archive_path.display());
                println!("Destination:          {}", summary.destination.display());
                println!("Would Extract Files:  {}", summary.extracted_files);
                println!("Would Create Dirs:    {}", summary.created_directories);
                println!("Skipped Files:        {}", summary.skipped_files);
                if summary.filtered_out_entries > 0 {
                    println!("Filtered Out:         {}", summary.filtered_out_entries);
                }
                println!(
                    "Total Data Size:      {}",
                    unpackr::cli::inspect::format_bytes(summary.total_uncompressed_bytes)
                );
                println!("Changes Written:      0 files (archive and destination untouched)");
                if let Some(ref hint) = summary.diagnostic_hint {
                    println!("Hint:                 {}", hint);
                }
                println!("================================================================================");
            } else {
                println!("================================================================================");
                println!("                           UNPACKR EXTRACTION COMPLETE                          ");
                println!("================================================================================");
                println!("Job ID:               {}", summary.job_id);
                println!("Archive:              {}", summary.archive_path.display());
                println!("Destination:          {}", summary.destination.display());
                println!("Manifest:             {}", summary.manifest_path.display());
                println!("Extracted Files:      {}", summary.extracted_files);
                println!("Created Directories:  {}", summary.created_directories);
                println!("Skipped Files:        {}", summary.skipped_files);
                if summary.filtered_out_entries > 0 {
                    println!("Filtered Out:         {}", summary.filtered_out_entries);
                }
                println!(
                    "Data Written:         {}",
                    unpackr::cli::inspect::format_bytes(summary.total_uncompressed_bytes)
                );
                if summary.sparse_bytes_saved > 0 {
                    println!(
                        "Sparse Space Saved:   {}",
                        unpackr::cli::inspect::format_bytes(summary.sparse_bytes_saved)
                    );
                }
                if summary.reclaimed_archive_bytes > 0 {
                    println!(
                        "Archive Reclaimed:    {}",
                        unpackr::cli::inspect::format_bytes(summary.reclaimed_archive_bytes)
                    );
                }
                println!(
                    "Peak Disk Footprint:  {}",
                    unpackr::cli::inspect::format_bytes(summary.peak_disk_footprint_bytes)
                );
                if let Some(base) = summary.baseline_free_bytes {
                    println!(
                        "Baseline Free Space:  {}",
                        unpackr::cli::inspect::format_bytes(base)
                    );
                }
                if let Some(min_f) = summary.min_free_bytes_observed {
                    println!(
                        "Min Free Observed:    {}",
                        unpackr::cli::inspect::format_bytes(min_f)
                    );
                }
                if let Some(final_f) = summary.final_free_bytes {
                    println!(
                        "Final Free Space:     {}",
                        unpackr::cli::inspect::format_bytes(final_f)
                    );
                }
                if let Some(peak_ov) = summary.peak_net_overhead_bytes {
                    println!(
                        "Peak Net Overhead:    {}",
                        unpackr::cli::inspect::format_bytes(peak_ov)
                    );
                }
                if let Some(arch_phys) = summary.final_archive_physical_bytes {
                    println!(
                        "Final Archive Phys:   {}",
                        unpackr::cli::inspect::format_bytes(arch_phys)
                    );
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
            }
        }
        Some(Commands::Resume {
            target,
            destination,
            archive,
            retry_failed,
            verify,
            collision,
            reclaim_archive,
            reclaim_mode,
            stream_reclaim,
            min_free_bytes,
            max_disk_overhead,
            stream_reclaim_interval,
            io_buffer_size,
            entry_order,
            include,
            exclude,
            allow_sleep,
            delete_archive_after_verify,
            yes,
            max_total_size,
            max_file_size,
            max_entries,
            password,
            password_stdin,
            prompt_password,
            json,
            progress_json,
        }) => {
            let resolved_pw =
                unpackr::cli::resolve_password(password, password_stdin, prompt_password)?;
            unpackr::cli::resume::run_resume_with_options(
                &target,
                destination,
                archive,
                retry_failed,
                verify,
                collision,
                reclaim_archive,
                reclaim_mode.into(),
                stream_reclaim,
                min_free_bytes,
                max_disk_overhead,
                stream_reclaim_interval,
                io_buffer_size,
                entry_order,
                include,
                exclude,
                allow_sleep,
                delete_archive_after_verify,
                yes,
                max_total_size,
                max_file_size,
                max_entries,
                resolved_pw,
                json,
                progress_json,
                cli.verbose,
                cli.quiet,
            )?;
        }
        Some(Commands::Status { job_id, json }) => {
            unpackr::cli::status::run_status(&job_id, json)?;
        }
        Some(Commands::Verify {
            job_id,
            report,
            json,
            progress_json,
        }) => {
            unpackr::cli::verify::run_verify_with_report(
                &job_id,
                json,
                progress_json,
                cli.quiet,
                report.as_deref(),
            )?;
        }
        Some(Commands::Cancel {
            job_id,
            clean,
            json,
        }) => {
            unpackr::cli::cancel::run_cancel(&job_id, clean, json)?;
        }
        Some(Commands::Bench {
            archive,
            entries,
            size_mb,
            json,
        }) => {
            unpackr::cli::bench::run_bench(archive, entries, size_mb, json, cli.verbose)?;
        }
        Some(Commands::Completions { shell }) => {
            unpackr::cli::completions::run_completions(shell);
        }
    }

    Ok(())
}

fn main() {
    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }

    let cli = Cli::parse();

    if let Err(err) = run(cli) {
        if let Some(io_err) = err.downcast_ref::<std::io::Error>() {
            if io_err.kind() == std::io::ErrorKind::BrokenPipe {
                std::process::exit(0);
            }
        }
        if std::io::stderr().is_terminal() {
            eprintln!("\x1b[1;31merror:\x1b[0m {}", err);
            let mut source = err.source();
            while let Some(s) = source {
                eprintln!("  \x1b[1;33mcaused by:\x1b[0m {}", s);
                source = s.source();
            }
        } else {
            eprintln!("error: {}", err);
            let mut source = err.source();
            while let Some(s) = source {
                eprintln!("  caused by: {}", s);
                source = s.source();
            }
        }
        std::process::exit(1);
    }
}
