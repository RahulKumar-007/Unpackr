use crate::archive::EntryState;
use crate::cli::progress::{ProgressMode, ProgressRenderer};
use crate::state::job::find_manifest_file;
use crate::state::tracker::StateTracker;
use anyhow::{bail, Result};
use std::path::Path;
use std::time::Instant;

pub fn run_verify(
    job_id_or_path: &str,
    json: bool,
    progress_json: bool,
    quiet: bool,
) -> Result<()> {
    run_verify_with_report(job_id_or_path, json, progress_json, quiet, None)
}

pub fn run_verify_with_report(
    job_id_or_path: &str,
    json: bool,
    progress_json: bool,
    quiet: bool,
    report_path: Option<&Path>,
) -> Result<()> {
    let manifest_path = match find_manifest_file(job_id_or_path) {
        Some(p) => p,
        None => bail!(
            "Could not find manifest for job or path: '{}'",
            job_id_or_path
        ),
    };

    let tracker = StateTracker::load_from_file(&manifest_path)?;

    // Check archive identity if archive is present
    let archive_status = if tracker.manifest.archive.path.exists() {
        match tracker.verify_archive_identity(&tracker.manifest.archive.path) {
            Ok(()) => "Source Archive: MATCH (Identical to initial inspection)",
            Err(_e) => "Source Archive: MISMATCH or modified",
        }
    } else {
        "Source Archive: NOT PRESENT (Already moved or deleted)"
    };

    let start = Instant::now();
    let mut renderer = ProgressRenderer::new(ProgressMode::choose(quiet, json, progress_json));
    let failures = tracker.verify_extracted_output_with_progress(|p| {
        renderer.render_verify(&p);
    });
    let elapsed_secs = start.elapsed().as_secs_f64();
    let verified_entries_count = tracker.manifest.verified_count();
    let total_bytes = tracker.manifest.verified_uncompressed_bytes();
    let mut crc32_verified_entries = 0usize;
    let mut blake3_verified_entries = 0usize;
    for record in tracker.manifest.entries.values() {
        if !record.is_dir
            && !record.is_symlink
            && matches!(record.state, EntryState::Verified | EntryState::Reclaimed)
        {
            if record.has_crc32 {
                crc32_verified_entries += 1;
            }
            if record.blake3.is_some() {
                blake3_verified_entries += 1;
            }
        }
    }
    renderer.render_verify_done(
        &tracker.manifest.job_id,
        verified_entries_count,
        total_bytes,
        failures.len(),
        elapsed_secs,
    );

    let json_report = serde_json::json!({
        "job_id": tracker.manifest.job_id,
        "manifest_path": manifest_path,
        "format": tracker.manifest.archive.format,
        "total_verified_entries": verified_entries_count,
        "crc32_verified_entries": crc32_verified_entries,
        "blake3_verified_entries": blake3_verified_entries,
        "failures_count": failures.len(),
        "failures": failures.iter().map(|f| {
            serde_json::json!({
                "entry": f.entry_name,
                "path": f.path,
                "reason": f.reason,
            })
        }).collect::<Vec<_>>(),
    });

    let mut text_report = String::new();
    use std::fmt::Write as _;
    let _ = writeln!(
        text_report,
        "================================================================================"
    );
    let _ = writeln!(
        text_report,
        "                         UNPACKR DESTINATION VERIFICATION                       "
    );
    let _ = writeln!(
        text_report,
        "================================================================================"
    );
    let _ = writeln!(
        text_report,
        "Job ID:               {}",
        tracker.manifest.job_id
    );
    let _ = writeln!(
        text_report,
        "Format:               {}",
        tracker.manifest.archive.format.display_name()
    );
    let _ = writeln!(
        text_report,
        "Destination:          {}",
        tracker.manifest.destination.display()
    );
    let _ = writeln!(text_report, "{}", archive_status);
    let _ = writeln!(
        text_report,
        "Checked Entries:      {}",
        verified_entries_count
    );
    let _ = writeln!(
        text_report,
        "--------------------------------------------------------------------------------"
    );
    if failures.is_empty() {
        let pass_msg = match (crc32_verified_entries > 0, blake3_verified_entries > 0) {
            (true, true) => "PASS (All files byte-verified against archive CRC-32 & BLAKE3)",
            (true, false) => "PASS (All files byte-verified against archive CRC-32)",
            (false, true) => "PASS (All files byte-verified against BLAKE3)",
            (false, false) => "PASS (All files verified by size; no stored checksums)",
        };
        let _ = writeln!(text_report, "Integrity Status:     {}", pass_msg);
        let _ = writeln!(
            text_report,
            "================================================================================"
        );
    } else {
        let _ = writeln!(
            text_report,
            "Integrity Status:     FAIL ({} integrity violation(s) detected!)",
            failures.len()
        );
        let _ = writeln!(
            text_report,
            "--------------------------------------------------------------------------------"
        );
        for f in &failures {
            let _ = writeln!(
                text_report,
                "  FAIL: {} ({:?}) - {}",
                f.entry_name, f.path, f.reason
            );
        }
        let _ = writeln!(
            text_report,
            "================================================================================"
        );
    }

    if let Some(path) = report_path {
        crate::cli::write_report_file(path, json, &json_report, &text_report)?;
    }

    if progress_json {
        if !failures.is_empty() {
            bail!(
                "Integrity check failed with {} mismatch(es)",
                failures.len()
            );
        }
        return Ok(());
    }

    if json {
        println!("{}", serde_json::to_string_pretty(&json_report)?);
        if !failures.is_empty() {
            bail!(
                "Integrity check failed with {} mismatch(es)",
                failures.len()
            );
        }
        return Ok(());
    }

    print!("{}", text_report);
    if failures.is_empty() {
        Ok(())
    } else {
        bail!(
            "Integrity verification failed for {} file(s)",
            failures.len()
        );
    }
}
