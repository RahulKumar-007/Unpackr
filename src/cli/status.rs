use crate::cli::inspect::format_bytes;
use crate::state::job::find_manifest_file;
use crate::state::manifest::ExtractionManifest;
use anyhow::{bail, Result};

pub fn run_status(job_id_or_path: &str, json: bool) -> Result<()> {
    let manifest_path = match find_manifest_file(job_id_or_path) {
        Some(p) => p,
        None => bail!(
            "Could not find manifest for job or path: '{}'",
            job_id_or_path
        ),
    };

    let manifest = ExtractionManifest::load(&manifest_path)?;

    if json {
        println!("{}", serde_json::to_string_pretty(&manifest)?);
        return Ok(());
    }

    let total = manifest.entries.len();
    let verified = manifest.verified_count();
    let reclaimed = manifest.reclaimed_count();
    let skipped = manifest.skipped_count();
    let extracted = manifest.extracted_count();
    let extracting = manifest.extracting_count();
    let pending = manifest.pending_count();
    let failed = manifest.failed_count();
    let progress = manifest.progress_percent();

    println!("================================================================================");
    println!("                              UNPACKR JOB STATUS                                ");
    println!("================================================================================");
    println!("Job ID:               {}", manifest.job_id);
    println!("Archive Path:         {}", manifest.archive.path.display());
    println!(
        "Format:               {}",
        manifest.archive.format.display_name()
    );
    if manifest.archive.format.is_rar()
        || manifest.archive.format.is_sevenz()
        || manifest.archive.is_solid
        || manifest.archive.is_multi_volume
    {
        println!(
            "Solid Archive:        {}",
            if manifest.archive.is_solid {
                "Yes"
            } else {
                "No"
            }
        );
        if manifest.archive.is_multi_volume {
            println!(
                "Multi-Volume:         Yes ({} volumes)",
                manifest.archive.volumes.len()
            );
        } else if manifest.archive.format.is_rar() {
            println!("Multi-Volume:         No");
        }
    }
    if manifest.archive.format.is_rar()
        || manifest.archive.format.is_tar()
        || manifest.archive.format.is_sevenz()
        || !manifest.archive.reclaim_supported
    {
        println!(
            "Reclaim Supported:    {}",
            if manifest.archive.reclaim_supported {
                "Yes"
            } else {
                "No"
            }
        );
    }
    if let Some(mode) = manifest.reclaim_mode {
        println!("Reclaim Mode:         {}", mode);
    }
    if let Some(offset) = manifest.tail_truncated_offset {
        println!("Tail Truncated To:    {}", format_bytes(offset));
    }
    println!(
        "Archive Size (Logical): {}",
        format_bytes(manifest.archive.size)
    );
    if manifest.archive.is_multi_volume && !manifest.archive.volumes.is_empty() {
        let mut any_exists = false;
        let mut total_phys = 0u64;
        for vol in &manifest.archive.volumes {
            if vol.exists() {
                any_exists = true;
                if let Ok(phys) = crate::reclamation::get_physical_allocated_bytes(vol) {
                    total_phys = total_phys.saturating_add(phys);
                }
            }
        }
        if any_exists {
            println!("Archive Size (Physical):{}", format_bytes(total_phys));
        }
    } else if manifest.archive.path.exists() {
        if let Ok(phys) = crate::reclamation::get_physical_allocated_bytes(&manifest.archive.path) {
            println!("Archive Size (Physical):{}", format_bytes(phys));
        }
    }
    println!("Archive Identity:     {}", manifest.archive.identity);
    println!("Destination:          {}", manifest.destination.display());
    println!("Manifest File:        {}", manifest_path.display());
    println!("Progress:             {:>5.1}%", progress);
    println!("--------------------------------------------------------------------------------");
    println!("Entry Counts (Total: {}):", total);
    println!("  Verified:           {}", verified);
    println!("  Reclaimed:          {}", reclaimed);
    println!("  Skipped:            {}", skipped);
    println!("  Extracted:          {}", extracted);
    println!("  Extracting:         {}", extracting);
    println!("  Pending:            {}", pending);
    println!("  Failed:             {}", failed);
    println!("--------------------------------------------------------------------------------");
    println!("Data Totals:");
    println!(
        "  Total Expected:     {}",
        format_bytes(manifest.total_uncompressed_bytes())
    );
    println!(
        "  Verified on Disk:   {}",
        format_bytes(manifest.verified_uncompressed_bytes())
    );

    if failed > 0 {
        println!(
            "--------------------------------------------------------------------------------"
        );
        println!("Failed Entries:");
        for (name, entry) in &manifest.entries {
            if let crate::archive::EntryState::Failed(reason) = &entry.state {
                println!("  - {}: {}", name, reason);
            }
        }
    }

    println!("================================================================================");
    Ok(())
}
