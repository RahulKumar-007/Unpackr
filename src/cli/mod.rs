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

/// Strategy for in-place archive storage reclamation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum CliReclaimMode {
    /// Automatically choose hole punching, or tail truncation on non-sparse filesystems for eligible ZIPs.
    #[default]
    Auto,
    /// Punch holes in-place inside extracted entry byte ranges (requires sparse-capable filesystem).
    HolePunch,
    /// Progressively truncate eligible ZIP archives from the tail in descending offset order.
    TailTruncate,
}

impl From<CliReclaimMode> for crate::reclamation::ReclaimMode {
    fn from(mode: CliReclaimMode) -> Self {
        match mode {
            CliReclaimMode::Auto => crate::reclamation::ReclaimMode::Auto,
            CliReclaimMode::HolePunch => crate::reclamation::ReclaimMode::HolePunch,
            CliReclaimMode::TailTruncate => crate::reclamation::ReclaimMode::TailTruncate,
        }
    }
}

/// Reads a single password line from `reader` and strips a trailing `\r\n`, `\n`, or `\r`.
/// Returns `Ok(None)` on immediate EOF.
pub fn read_password_from_reader<R: io::BufRead>(mut reader: R) -> anyhow::Result<Option<String>> {
    let mut line = String::new();
    let bytes = reader.read_line(&mut line)?;
    if bytes == 0 {
        return Ok(None);
    }
    if line.ends_with('\n') {
        line.pop();
    }
    if line.ends_with('\r') {
        line.pop();
    }
    Ok(Some(line))
}

/// Resolves an optional archive password from `--password`, `--password-stdin`, or `-P`/`--prompt-password`.
///
/// The returned password is kept strictly in memory and must never be echoed to stdout,
/// stderr, JSON output, or exported reports.
pub fn resolve_password(
    password: Option<String>,
    password_stdin: bool,
    prompt_password: bool,
) -> anyhow::Result<Option<String>> {
    let sources = usize::from(password.is_some())
        + usize::from(password_stdin)
        + usize::from(prompt_password);
    if sources > 1 {
        anyhow::bail!("Specify at most one of --password, --password-stdin, or --prompt-password");
    }
    if let Some(p) = password {
        return Ok(Some(p));
    }
    if password_stdin {
        let stdin = io::stdin();
        return read_password_from_reader(stdin.lock());
    }
    if prompt_password {
        let p = rpassword::prompt_password("Archive password: ")
            .map_err(|e| anyhow::anyhow!("Failed to read password from terminal: {}", e))?;
        return Ok(Some(p));
    }
    Ok(None)
}

/// Writes an exported report to `path`, creating missing parent directories.
/// Uses pretty JSON when `force_json` is true or `path` ends with `.json` (case-insensitive);
/// otherwise writes `text_content`.
pub fn write_report_file(
    path: &Path,
    force_json: bool,
    json_value: &serde_json::Value,
    text_content: &str,
) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let use_json = force_json
        || path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("json"));
    let payload = if use_json {
        serde_json::to_string_pretty(json_value)?
    } else {
        text_content.to_string()
    };
    std::fs::write(path, payload)?;
    Ok(())
}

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
    long_about = "Unpackr extracts large ZIP, Zip64, RAR4, RAR5, TAR (including .tar.gz, .tar.bz2, .tar.xz, .tar.zst), and 7Z archives while minimizing peak disk space usage through incremental verified extraction and storage reclamation."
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
        /// Optional path to a target archive (.zip, .rar, .tar*, .7z) to load on startup
        archive: Option<PathBuf>,
    },

    /// Inspect an archive and display detailed entry metadata and offsets without extracting
    #[command(visible_alias = "i")]
    Inspect {
        /// Path to the target archive (.zip, .rar, .tar, .tar.gz, .tar.bz2, .tar.xz, .tar.zst, .7z)
        archive: PathBuf,

        /// Password for encrypted archives (ZIP, RAR, 7Z); kept in memory only (may appear in shell history/ps; prefer --password-stdin or -P)
        #[arg(long, conflicts_with_all = ["password_stdin", "prompt_password"])]
        password: Option<String>,

        /// Read archive password from the first line of stdin (strips trailing CR/LF); kept in memory only
        #[arg(long, conflicts_with_all = ["password", "prompt_password"])]
        password_stdin: bool,

        /// Prompt interactively for the archive password without echoing input; kept in memory only
        #[arg(short = 'P', long = "prompt-password", conflicts_with_all = ["password", "password_stdin"])]
        prompt_password: bool,

        /// Output inspection details in JSON format
        #[arg(long)]
        json: bool,

        /// Limit the number of entries displayed in the table (default: 50)
        #[arg(long, default_value = "50")]
        limit: usize,
    },

    /// Quickly check if a ZIP, RAR, TAR, or 7Z archive can be extracted with available disk space (read-only)
    #[command(visible_alias = "chk")]
    Check {
        /// Path to the target archive (.zip, .rar, .tar, .tar.gz, .tar.bz2, .tar.xz, .tar.zst, .7z)
        archive: PathBuf,

        /// Optional destination directory (defaults to archive parent directory)
        destination: Option<PathBuf>,

        /// Optional minimum free disk space safety floor (default: 0 for true physical check)
        #[arg(long, visible_alias = "min-free-space", value_parser = parse_byte_size)]
        min_free_bytes: Option<u64>,

        /// Password for encrypted archives (ZIP, RAR, 7Z); kept in memory only (may appear in shell history/ps; prefer --password-stdin or -P)
        #[arg(long, conflicts_with_all = ["password_stdin", "prompt_password"])]
        password: Option<String>,

        /// Read archive password from the first line of stdin (strips trailing CR/LF); kept in memory only
        #[arg(long, conflicts_with_all = ["password", "prompt_password"])]
        password_stdin: bool,

        /// Prompt interactively for the archive password without echoing input; kept in memory only
        #[arg(short = 'P', long = "prompt-password", conflicts_with_all = ["password", "password_stdin"])]
        prompt_password: bool,

        /// Write check report to a file (JSON if --json or .json extension, plain text otherwise)
        #[arg(long, value_name = "PATH")]
        report: Option<PathBuf>,

        /// Output quick check result in JSON format
        #[arg(long)]
        json: bool,
    },

    /// Analyze archive feasibility, space requirements, and recommended flags (strictly read-only)
    #[command(visible_alias = "p")]
    Plan {
        /// Path to the target archive (.zip, .rar, .tar, .tar.gz, .tar.bz2, .tar.xz, .tar.zst, .7z)
        archive: PathBuf,

        /// Optional destination directory (defaults to archive parent directory)
        destination: Option<PathBuf>,

        /// Target minimum free disk space safety floor (e.g. 5GiB, 5GB, or bytes)
        #[arg(long, visible_alias = "min-free-space", value_parser = parse_byte_size)]
        min_free_bytes: Option<u64>,

        /// Password for encrypted archives (ZIP, RAR, 7Z); kept in memory only (may appear in shell history/ps; prefer --password-stdin or -P)
        #[arg(long, conflicts_with_all = ["password_stdin", "prompt_password"])]
        password: Option<String>,

        /// Read archive password from the first line of stdin (strips trailing CR/LF); kept in memory only
        #[arg(long, conflicts_with_all = ["password", "prompt_password"])]
        password_stdin: bool,

        /// Prompt interactively for the archive password without echoing input; kept in memory only
        #[arg(short = 'P', long = "prompt-password", conflicts_with_all = ["password", "password_stdin"])]
        prompt_password: bool,

        /// Write pre-flight plan report to a file (JSON if --json or .json extension, plain text otherwise)
        #[arg(long, value_name = "PATH")]
        report: Option<PathBuf>,

        /// Output pre-flight plan in JSON format
        #[arg(long)]
        json: bool,
    },

    /// Extract a ZIP, RAR, TAR, or 7Z archive with streaming verification and low disk space usage
    #[command(visible_alias = "x")]
    Extract {
        /// Path to the archive (.zip, .rar, .tar, .tar.gz, .tar.bz2, .tar.xz, .tar.zst, .7z)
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

        /// In-place reclamation strategy: auto, hole-punch, or tail-truncate (eligible unencrypted ZIPs only)
        #[arg(long, default_value = "auto", value_enum)]
        reclaim_mode: CliReclaimMode,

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

        /// Extract only entries matching at least one glob pattern (repeatable; disables reclamation and post-verify archive deletion)
        #[arg(long = "include", value_name = "GLOB")]
        include: Vec<String>,

        /// Skip entries matching any glob pattern, overriding --include (repeatable; disables reclamation and post-verify archive deletion)
        #[arg(long = "exclude", value_name = "GLOB")]
        exclude: Vec<String>,

        /// Simulate extraction and validate paths, filters, limits, and collisions without writing files or modifying the archive
        #[arg(long)]
        dry_run: bool,

        /// Skip single-pass BLAKE3 hashing and batched parent-directory fsync in read-only standard mode (CRC-32 and size checks remain active)
        #[arg(long)]
        fast_verify: bool,

        /// Allow the OS to sleep during long extractions (by default sleep is inhibited while extracting)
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

        /// Password for encrypted archives (ZIP, RAR, 7Z); kept in memory only, never persisted (may appear in shell history/ps; prefer --password-stdin or -P)
        #[arg(long, conflicts_with_all = ["password_stdin", "prompt_password"])]
        password: Option<String>,

        /// Read archive password from the first line of stdin (strips trailing CR/LF); kept in memory only
        #[arg(long, conflicts_with_all = ["password", "prompt_password"])]
        password_stdin: bool,

        /// Prompt interactively for the archive password without echoing input; kept in memory only
        #[arg(short = 'P', long = "prompt-password", conflicts_with_all = ["password", "password_stdin"])]
        prompt_password: bool,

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

        /// In-place reclamation strategy: auto, hole-punch, or tail-truncate (eligible unencrypted ZIPs only)
        #[arg(long, default_value = "auto", value_enum)]
        reclaim_mode: CliReclaimMode,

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

        /// Resume only entries matching at least one glob pattern (repeatable; disables reclamation and post-verify archive deletion)
        #[arg(long = "include", value_name = "GLOB")]
        include: Vec<String>,

        /// Skip entries matching any glob pattern, overriding --include (repeatable; disables reclamation and post-verify archive deletion)
        #[arg(long = "exclude", value_name = "GLOB")]
        exclude: Vec<String>,

        /// Allow the OS to sleep during long extractions (by default sleep is inhibited while extracting)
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

        /// Password for encrypted archives (ZIP, RAR, 7Z); kept in memory only, never persisted (may appear in shell history/ps; prefer --password-stdin or -P)
        #[arg(long, conflicts_with_all = ["password_stdin", "prompt_password"])]
        password: Option<String>,

        /// Read archive password from the first line of stdin (strips trailing CR/LF); kept in memory only
        #[arg(long, conflicts_with_all = ["password", "prompt_password"])]
        password_stdin: bool,

        /// Prompt interactively for the archive password without echoing input; kept in memory only
        #[arg(short = 'P', long = "prompt-password", conflicts_with_all = ["password", "password_stdin"])]
        prompt_password: bool,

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

        /// Write verification report to a file (JSON if --json or .json extension, plain text otherwise)
        #[arg(long, value_name = "PATH")]
        report: Option<PathBuf>,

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
    use super::*;
    use crate::reclamation::ReclaimMode;
    use std::io::Cursor;
    use tempfile::TempDir;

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

    #[test]
    fn test_read_password_from_reader_trims_crlf() {
        assert_eq!(
            read_password_from_reader(Cursor::new("s3cr3t\r\n")).unwrap(),
            Some("s3cr3t".to_string())
        );
        assert_eq!(
            read_password_from_reader(Cursor::new("s3cr3t\nsecond-line\n")).unwrap(),
            Some("s3cr3t".to_string())
        );
        assert_eq!(
            read_password_from_reader(Cursor::new("no-newline")).unwrap(),
            Some("no-newline".to_string())
        );
        assert_eq!(
            read_password_from_reader(Cursor::new("  spaced  \r\n")).unwrap(),
            Some("  spaced  ".to_string())
        );
        assert_eq!(read_password_from_reader(Cursor::new("")).unwrap(), None);
        assert_eq!(
            read_password_from_reader(Cursor::new("\n")).unwrap(),
            Some(String::new())
        );
    }

    #[test]
    fn test_resolve_password_direct_and_conflicts() {
        assert_eq!(resolve_password(None, false, false).unwrap(), None);
        assert_eq!(
            resolve_password(Some("pw".to_string()), false, false).unwrap(),
            Some("pw".to_string())
        );
        assert!(resolve_password(Some("pw".to_string()), true, false).is_err());
        assert!(resolve_password(Some("pw".to_string()), false, true).is_err());
        assert!(resolve_password(None, true, true).is_err());
        assert!(resolve_password(Some("pw".to_string()), true, true).is_err());

        // Clap-level conflict enforcement
        assert!(Cli::try_parse_from([
            "unpackr",
            "inspect",
            "a.zip",
            "--password",
            "x",
            "--password-stdin"
        ])
        .is_err());
        assert!(
            Cli::try_parse_from(["unpackr", "check", "a.zip", "--password", "x", "-P"]).is_err()
        );
        assert!(Cli::try_parse_from([
            "unpackr",
            "plan",
            "a.zip",
            "--password-stdin",
            "--prompt-password"
        ])
        .is_err());
        assert!(Cli::try_parse_from([
            "unpackr",
            "extract",
            "a.zip",
            "out",
            "--password",
            "x",
            "-P"
        ])
        .is_err());
        assert!(
            Cli::try_parse_from(["unpackr", "resume", "job1", "--password-stdin", "-P"]).is_err()
        );
    }

    #[test]
    fn test_cli_reclaim_mode_conversion_and_flags() {
        assert_eq!(ReclaimMode::from(CliReclaimMode::Auto), ReclaimMode::Auto);
        assert_eq!(
            ReclaimMode::from(CliReclaimMode::HolePunch),
            ReclaimMode::HolePunch
        );
        assert_eq!(
            ReclaimMode::from(CliReclaimMode::TailTruncate),
            ReclaimMode::TailTruncate
        );

        let cli = Cli::try_parse_from([
            "unpackr",
            "extract",
            "a.zip",
            "out",
            "--reclaim-mode",
            "tail-truncate",
            "--include",
            "*.txt",
            "--exclude",
            "secret/*",
            "--dry-run",
            "--fast-verify",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Extract {
                reclaim_mode,
                include,
                exclude,
                dry_run,
                fast_verify,
                ..
            }) => {
                assert_eq!(reclaim_mode, CliReclaimMode::TailTruncate);
                assert_eq!(include, vec!["*.txt"]);
                assert_eq!(exclude, vec!["secret/*"]);
                assert!(dry_run);
                assert!(fast_verify);
            }
            _ => panic!("expected Extract command"),
        }
    }

    #[test]
    fn test_write_report_file_json_and_text_creates_parents() {
        let dir = TempDir::new().unwrap();
        let val = serde_json::json!({ "verdict": "StandardOk", "entries": 3 });

        let json_path = dir.path().join("nested/sub/report.json");
        write_report_file(&json_path, false, &val, "plain text").unwrap();
        let raw_json = std::fs::read_to_string(&json_path).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&raw_json).unwrap();
        assert_eq!(parsed["verdict"], "StandardOk");

        let txt_path = dir.path().join("nested/out/report.txt");
        write_report_file(&txt_path, false, &val, "plain report text").unwrap();
        assert_eq!(
            std::fs::read_to_string(&txt_path).unwrap(),
            "plain report text"
        );

        let forced_json_path = dir.path().join("report.txt");
        write_report_file(&forced_json_path, true, &val, "ignored").unwrap();
        let forced_parsed: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&forced_json_path).unwrap()).unwrap();
        assert_eq!(forced_parsed["entries"], 3);
    }
}
