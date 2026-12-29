pub mod bench;
pub mod cancel;
pub mod completions;
pub mod inspect;
pub mod plan;
pub mod progress;
pub mod resume;
pub mod status;
pub mod verify;

use clap::{Parser, Subcommand};
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};

/// Parses a human-readable byte size string into exact bytes.
/// Supports raw integers (`5368709120`), SI (`KB`, `MB`, `GB`, `TB`), and IEC (`KiB`, `MiB`, `GiB`, `TiB`),
/// case-insensitive, optional fractional decimals (`2.5GiB`, `0.5GB`), and optional underscores.
pub fn parse_byte_size(raw: &str) -> Result<u64, String> {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| *c != '_' && !c.is_whitespace())
        .collect();
    if cleaned.is_empty() {
        return Err("Size value cannot be empty".to_string());
    }

    let split_idx = cleaned
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(cleaned.len());
    let (num_str, unit_str) = cleaned.split_at(split_idx);
    if num_str.is_empty() || num_str == "." {
        return Err(format!("Invalid numeric size in '{}'", raw));
    }

    let unit_lower = unit_str.to_ascii_lowercase();
    let multiplier: u128 = match unit_lower.as_str() {
        "" | "b" => 1,
        "k" | "kb" => 1_000,
        "m" | "mb" => 1_000_000,
        "g" | "gb" => 1_000_000_000,
        "t" | "tb" => 1_000_000_000_000,
        "ki" | "kib" => 1_024,
        "mi" | "mib" => 1_024 * 1_024,
        "gi" | "gib" => 1_024 * 1_024 * 1_024,
        "ti" | "tib" => 1_024u128 * 1_024 * 1_024 * 1_024,
        other => {
            return Err(format!(
                "Unknown size unit '{}' in '{}' (use B, KB/MB/GB/TB, KiB/MiB/GiB/TiB)",
                other, raw
            ))
        }
    };

    if num_str.contains('.') {
        let val: f64 = num_str
            .parse()
            .map_err(|_| format!("Invalid decimal size '{}' in '{}'", num_str, raw))?;
        if !val.is_finite() || val < 0.0 {
            return Err(format!(
                "Size must be non-negative finite number in '{}'",
                raw
            ));
        }
        let bytes = val * (multiplier as f64);
        if bytes > u64::MAX as f64 {
            return Err(format!("Size '{}' overflows u64", raw));
        }
        Ok(bytes.round() as u64)
    } else {
        let val: u128 = num_str
            .parse()
            .map_err(|_| format!("Invalid integer size '{}' in '{}'", num_str, raw))?;
        let total = val
            .checked_mul(multiplier)
            .ok_or_else(|| format!("Size '{}' overflows u64", raw))?;
        u64::try_from(total).map_err(|_| format!("Size '{}' overflows u64", raw))
    }
}

/// Prompts for interactive confirmation before destructive in-place archive reclamation.
/// Returns Ok(true) if confirmed (or non-interactive / `--yes` passed), Ok(false) if user declined.
pub fn confirm_destructive_reclaim(
    archive: &Path,
    destination: &Path,
    stream_reclaim: bool,
    min_free_bytes: Option<u64>,
    max_disk_overhead: Option<u64>,
    assume_yes: bool,
) -> anyhow::Result<bool> {
    if assume_yes || !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Ok(true);
    }

    let mode = if stream_reclaim {
        "in-place MID-ENTRY streaming hole punching (--reclaim-archive --stream-reclaim)"
    } else {
        "in-place entry-level hole punching (--reclaim-archive)"
    };
    eprintln!("WARNING: Destructive mode enabled: {}", mode);
    eprintln!("  Archive:     {}", archive.display());
    eprintln!("  Destination: {}", destination.display());
    if stream_reclaim {
        eprintln!("  Note:        Compressed bytes are punched BEFORE entry checksum verification completes.");
        eprintln!("               If aborted mid-entry, that entry cannot be re-extracted from the archive.");
    }
    if let Ok(plan) = plan::compute_extraction_plan(archive, destination, min_free_bytes) {
        if let Some(f) = plan.dest_free_bytes {
            eprintln!("  Free space:  {}", inspect::format_bytes(f));
        }
        eprintln!(
            "  Est. peak:   {} (entry-reclaim) / {} (stream-reclaim)",
            inspect::format_bytes(plan.peak_entry_reclaim_overhead_bytes),
            inspect::format_bytes(plan.peak_stream_reclaim_overhead_bytes)
        );
    }
    if let Some(floor) = min_free_bytes {
        eprintln!("  Floor cap:   {}", inspect::format_bytes(floor));
    }
    if let Some(overhead) = max_disk_overhead {
        eprintln!("  Overhead:    {}", inspect::format_bytes(overhead));
    }
    eprint!("Proceed and modify the source archive in-place? [y/N]: ");
    io::stderr().flush()?;

    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    let answer = line.trim().to_ascii_lowercase();
    Ok(answer == "y" || answer == "yes")
}

#[derive(Parser, Debug)]
#[command(
    name = "unpackr",
    author = "Unpackr Authors",
    version,
    about = "Production-quality, low-disk-space archive extraction engine",
    long_about = "Unpackr extracts large ZIP and RAR archives while minimizing peak disk space usage through incremental verified extraction and storage reclamation."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Commands>,

    /// Verbose logging output
    #[arg(short, long, global = true)]
    pub verbose: bool,

    /// Suppress progress bar output
    #[arg(short, long, global = true)]
    pub quiet: bool,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Launch the modern minimalist native desktop GUI (default when no subcommand is given)
    #[command(visible_alias = "gui")]
    Ui {
        /// Optional path to a target archive (.zip, .rar) to load on startup
        archive: Option<PathBuf>,
    },

    /// Inspect an archive and display detailed entry metadata and offsets without extracting
    #[command(visible_alias = "i")]
    Inspect {
        /// Path to the target archive (.zip, .rar)
        archive: PathBuf,

        /// Password for encrypted RAR archives (-p / -hp); kept in memory only
        #[arg(long)]
        password: Option<String>,

        /// Output inspection details in JSON format
        #[arg(long)]
        json: bool,

        /// Limit the number of entries displayed in the table (default: 50)
        #[arg(long, default_value = "50")]
        limit: usize,
    },

    /// Quickly check if a ZIP or RAR archive can be extracted with available disk space (read-only)
    #[command(visible_alias = "chk")]
    Check {
        /// Path to the target archive (.zip, .rar)
        archive: PathBuf,

        /// Optional destination directory (defaults to archive parent directory)
        destination: Option<PathBuf>,

        /// Optional minimum free disk space safety floor (default: 0 for true physical check)
        #[arg(long, visible_alias = "min-free-space", value_parser = parse_byte_size)]
        min_free_bytes: Option<u64>,

        /// Password for encrypted RAR archives (-p / -hp); kept in memory only
        #[arg(long)]
        password: Option<String>,

        /// Output quick check result in JSON format
        #[arg(long)]
        json: bool,
    },

    /// Analyze archive feasibility, space requirements, and recommended flags (strictly read-only)
    #[command(visible_alias = "p")]
    Plan {
        /// Path to the target archive (.zip, .rar)
        archive: PathBuf,

        /// Optional destination directory (defaults to archive parent directory)
        destination: Option<PathBuf>,

        /// Target minimum free disk space safety floor (e.g. 5GiB, 5GB, or bytes)
        #[arg(long, visible_alias = "min-free-space", value_parser = parse_byte_size)]
        min_free_bytes: Option<u64>,

        /// Password for encrypted RAR archives (-p / -hp); kept in memory only
        #[arg(long)]
        password: Option<String>,

        /// Output pre-flight plan in JSON format
        #[arg(long)]
        json: bool,
    },

    /// Extract an archive with streaming verification and low disk space usage
    #[command(visible_alias = "x")]
    Extract {
        /// Path to the archive
        archive: PathBuf,

        /// Destination directory
        destination: PathBuf,

        /// Collision policy if destination files exist: fail, skip, overwrite, rename (default: fail)
        #[arg(long, default_value = "fail", value_enum)]
        collision: crate::extraction::CollisionPolicy,

        /// Disable sparse file hole detection
        #[arg(long)]
        no_sparse: bool,

        /// Maximum allowed compression ratio before aborting (archive bomb protection, default: 100.0)
        #[arg(long, default_value = "100.0")]
        max_ratio: f64,

        /// Reclaim archive storage in-place during extraction (experimental/destructive mode)
        #[arg(long)]
        reclaim_archive: bool,

        /// Opt-in mid-entry progressive hole punching for very large entries (requires --reclaim-archive; destructive before CRC completes)
        #[arg(long, requires = "reclaim_archive")]
        stream_reclaim: bool,

        /// Hard minimum free disk space safety floor (e.g. 5GiB, 5GB, or raw bytes)
        #[arg(long, visible_alias = "min-free-space", value_parser = parse_byte_size)]
        min_free_bytes: Option<u64>,

        /// Maximum allowed net disk free-space decrease during extraction (e.g. 20GiB, 20GB, or bytes)
        #[arg(long, value_parser = parse_byte_size)]
        max_disk_overhead: Option<u64>,

        /// Interval between mid-entry hole punches when --stream-reclaim is set (e.g. 32MiB, 64MiB)
        #[arg(long, value_parser = parse_byte_size)]
        stream_reclaim_interval: Option<u64>,

        /// Streaming I/O buffer size (clamped to 64KiB..=64MiB, default: 4MiB)
        #[arg(long, value_parser = parse_byte_size)]
        io_buffer_size: Option<u64>,

        /// Entry processing order: offset (default), smallest-first, best-ratio
        #[arg(long, default_value = "offset", value_enum)]
        entry_order: crate::extraction::EntryOrder,

        /// Allow the OS to sleep during long extractions (by default sleep is inhibited on Windows)
        #[arg(long)]
        allow_sleep: bool,

        /// Run full CRC-32/BLAKE3 verification after extraction and delete source archive only if 0 failures
        #[arg(long)]
        delete_archive_after_verify: bool,

        /// Skip interactive confirmation prompt for destructive reclamation modes
        #[arg(short = 'y', long)]
        yes: bool,

        /// Maximum allowed total uncompressed bytes across all entries (DoS defense)
        #[arg(long)]
        max_total_size: Option<u64>,

        /// Maximum allowed uncompressed bytes for any single entry (DoS defense)
        #[arg(long)]
        max_file_size: Option<u64>,

        /// Maximum allowed entry count in archive (DoS defense, default: 100,000)
        #[arg(long)]
        max_entries: Option<usize>,

        /// Custom state directory for crash recovery journals (default: `<destination>/.unpackr/`)
        #[arg(long)]
        state_dir: Option<PathBuf>,

        /// Password for encrypted RAR archives (-p / -hp); kept in memory only, never persisted
        #[arg(long)]
        password: Option<String>,

        /// Output extraction summary in JSON format
        #[arg(long)]
        json: bool,

        /// Stream throttled JSONL progress events to stdout (implies quiet human output)
        #[arg(long)]
        progress_json: bool,
    },

    /// Resume an interrupted extraction job
    #[command(visible_alias = "r")]
    Resume {
        /// Job ID, destination directory, archive path, or manifest path
        target: String,

        /// Optional destination directory (if first argument is an archive)
        destination: Option<PathBuf>,

        /// Explicit path to archive if moved or not found in manifest
        #[arg(short, long)]
        archive: Option<PathBuf>,

        /// Retry entries that previously failed
        #[arg(long)]
        retry_failed: bool,

        /// Fully verify already extracted files before resuming
        #[arg(long)]
        verify: bool,

        /// Collision policy: fail, skip, overwrite, rename
        #[arg(long, value_enum)]
        collision: Option<crate::extraction::CollisionPolicy>,

        /// Reclaim archive storage in-place during resume
        #[arg(long)]
        reclaim_archive: bool,

        /// Opt-in mid-entry progressive hole punching during resume (requires --reclaim-archive; destructive before CRC completes)
        #[arg(long, requires = "reclaim_archive")]
        stream_reclaim: bool,

        /// Hard minimum free disk space safety floor (e.g. 5GiB, 5GB, or raw bytes)
        #[arg(long, visible_alias = "min-free-space", value_parser = parse_byte_size)]
        min_free_bytes: Option<u64>,

        /// Maximum allowed net disk free-space decrease during resume (e.g. 20GiB, 20GB, or bytes)
        #[arg(long, value_parser = parse_byte_size)]
        max_disk_overhead: Option<u64>,

        /// Interval between mid-entry hole punches when --stream-reclaim is set (e.g. 32MiB, 64MiB)
        #[arg(long, value_parser = parse_byte_size)]
        stream_reclaim_interval: Option<u64>,

        /// Streaming I/O buffer size (clamped to 64KiB..=64MiB, default: 4MiB)
        #[arg(long, value_parser = parse_byte_size)]
        io_buffer_size: Option<u64>,

        /// Entry processing order: offset (default), smallest-first, best-ratio
        #[arg(long, default_value = "offset", value_enum)]
        entry_order: crate::extraction::EntryOrder,

        /// Allow the OS to sleep during long extractions (by default sleep is inhibited on Windows)
        #[arg(long)]
        allow_sleep: bool,

        /// Run full CRC-32/BLAKE3 verification after extraction and delete source archive only if 0 failures
        #[arg(long)]
        delete_archive_after_verify: bool,

        /// Skip interactive confirmation prompt for destructive reclamation modes
        #[arg(short = 'y', long)]
        yes: bool,

        /// Maximum allowed total uncompressed bytes across all entries (DoS defense)
        #[arg(long)]
        max_total_size: Option<u64>,

        /// Maximum allowed uncompressed bytes for any single entry (DoS defense)
        #[arg(long)]
        max_file_size: Option<u64>,

        /// Maximum allowed entry count in archive (DoS defense)
        #[arg(long)]
        max_entries: Option<usize>,

        /// Password for encrypted RAR archives (-p / -hp); kept in memory only, never persisted
        #[arg(long)]
        password: Option<String>,

        /// Output resume summary in JSON format
        #[arg(long)]
        json: bool,

        /// Stream throttled JSONL progress events to stdout
        #[arg(long)]
        progress_json: bool,
    },

    /// Show current status and disk savings for a job
    #[command(visible_alias = "s")]
    Status {
        /// Job ID, destination directory, or manifest path to inspect
        job_id: String,

        /// Output status in JSON format
        #[arg(long)]
        json: bool,
    },

    /// Verify an extracted destination against archive metadata
    #[command(visible_alias = "v")]
    Verify {
        /// Job ID, destination directory, or manifest path to verify
        job_id: String,

        /// Output verification results in JSON format
        #[arg(long)]
        json: bool,

        /// Stream throttled JSONL progress events to stdout
        #[arg(long)]
        progress_json: bool,
    },

    /// Cancel an interrupted or incomplete extraction job
    #[command(visible_alias = "c")]
    Cancel {
        /// Job ID, destination directory, or manifest path to cancel
        job_id: String,

        /// Clean up and remove extracted files and destination directory
        #[arg(long)]
        clean: bool,

        /// Output cancellation result in JSON format
        #[arg(long)]
        json: bool,
    },

    /// Benchmark extraction performance and peak storage comparison on an archive
    #[command(visible_alias = "b")]
    Bench {
        /// Optional path to an archive to benchmark (or omit to generate an automated test workload)
        archive: Option<PathBuf>,

        /// Number of entries if generating a synthetic benchmark workload (default: 10)
        #[arg(long, default_value = "10")]
        entries: usize,

        /// Entry size in megabytes if generating a synthetic workload (default: 4)
        #[arg(long, default_value = "4")]
        size_mb: usize,

        /// Output benchmark results in JSON format
        #[arg(long)]
        json: bool,
    },

    /// Generate shell auto-completion scripts (bash, zsh, fish, elvish, powershell)
    Completions {
        /// Shell to generate completions for
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
}

#[cfg(test)]
mod tests {
    use super::parse_byte_size;

    #[test]
    fn test_parse_byte_size_variants() {
        assert_eq!(parse_byte_size("0").unwrap(), 0);
        assert_eq!(parse_byte_size("5368709120").unwrap(), 5_368_709_120);
        assert_eq!(parse_byte_size("5_368_709_120").unwrap(), 5_368_709_120);
        assert_eq!(parse_byte_size("5GiB").unwrap(), 5 * 1024 * 1024 * 1024);
        assert_eq!(parse_byte_size("5gib").unwrap(), 5 * 1024 * 1024 * 1024);
        assert_eq!(parse_byte_size("2.5GiB").unwrap(), 2_684_354_560);
        assert_eq!(parse_byte_size("20GB").unwrap(), 20_000_000_000);
        assert_eq!(parse_byte_size("512MiB").unwrap(), 512 * 1024 * 1024);
        assert_eq!(parse_byte_size("500MB").unwrap(), 500_000_000);
        assert_eq!(parse_byte_size("64KiB").unwrap(), 64 * 1024);
        assert_eq!(parse_byte_size("1TB").unwrap(), 1_000_000_000_000);
        assert_eq!(parse_byte_size("1TiB").unwrap(), 1_099_511_627_776);
        assert!(parse_byte_size("").is_err());
        assert!(parse_byte_size("10XB").is_err());
        assert!(parse_byte_size("-5GiB").is_err());
    }
}
