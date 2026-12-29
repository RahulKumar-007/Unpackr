use crate::extraction::engine::{ExtractionProgress, ExtractionSummary};
use crate::state::tracker::VerifyProgress;
use std::io::{self, IsTerminal, Write};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProgressMode {
    Quiet,
    Jsonl,
    Tty,
    Plain,
}

impl ProgressMode {
    pub fn choose(quiet: bool, json: bool, progress_json: bool) -> Self {
        if progress_json {
            ProgressMode::Jsonl
        } else if quiet || json {
            ProgressMode::Quiet
        } else if io::stderr().is_terminal() {
            ProgressMode::Tty
        } else {
            ProgressMode::Plain
        }
    }
}

/// Renders an ASCII progress bar like `[##########----------]`.
pub fn format_bar(pct: f64, width: usize) -> String {
    let clamped = pct.clamp(0.0, 100.0);
    let filled = ((clamped / 100.0) * width as f64).round() as usize;
    let filled = filled.min(width);
    let empty = width - filled;
    format!("[{}{}]", "#".repeat(filled), "-".repeat(empty))
}

/// Formats bytes concisely using binary IEC units (e.g. `18.62 GiB`, `512.0 MiB`).
pub fn format_short_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    const TIB: f64 = GIB * 1024.0;
    let b = bytes as f64;
    if b >= TIB {
        format!("{:.2} TiB", b / TIB)
    } else if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{} B", bytes)
    }
}

/// Formats an estimated time remaining given remaining bytes and throughput bytes/sec.
pub fn format_eta(remaining_bytes: u64, bytes_per_sec: f64) -> String {
    if remaining_bytes == 0 {
        return "0s".to_string();
    }
    if !bytes_per_sec.is_finite() || bytes_per_sec <= 0.0 {
        return "--".to_string();
    }
    let secs = (remaining_bytes as f64 / bytes_per_sec).ceil() as u64;
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    if h > 0 {
        format!("{}h {:02}m", h, m)
    } else if m > 0 {
        format!("{}m {:02}s", m, s)
    } else {
        format!("{}s", s)
    }
}

fn truncate_name(name: &str, max_chars: usize) -> String {
    let char_count = name.chars().count();
    if char_count <= max_chars {
        return name.to_string();
    }
    if max_chars <= 3 {
        return name.chars().take(max_chars).collect();
    }
    let keep = max_chars - 3;
    let tail: String = name.chars().skip(char_count - keep).collect();
    format!("...{}", tail)
}

pub struct ProgressRenderer {
    mode: ProgressMode,
    last_render: Option<Instant>,
    last_entry_index: usize,
    tty_line_active: bool,
    throttle_tty: Duration,
    throttle_plain: Duration,
    throttle_jsonl: Duration,
    last_bytes: u64,
    last_sample_time: Option<Instant>,
    rolling_mb_s: f64,
}

impl ProgressRenderer {
    pub fn new(mode: ProgressMode) -> Self {
        Self {
            mode,
            last_render: None,
            last_entry_index: 0,
            tty_line_active: false,
            throttle_tty: Duration::from_millis(125),
            throttle_plain: Duration::from_secs(5),
            throttle_jsonl: Duration::from_millis(250),
            last_bytes: 0,
            last_sample_time: None,
            rolling_mb_s: 0.0,
        }
    }

    pub fn mode(&self) -> ProgressMode {
        self.mode
    }

    fn update_rolling_speed(&mut self, bytes_now: u64, fallback_mb_s: f64) -> f64 {
        let now = Instant::now();
        if let Some(prev_t) = self.last_sample_time {
            let dt = now.duration_since(prev_t).as_secs_f64();
            if dt >= 0.2 {
                let db = bytes_now.saturating_sub(self.last_bytes) as f64 / 1_048_576.0;
                let inst = db / dt;
                self.rolling_mb_s = if self.rolling_mb_s <= 0.0 {
                    inst
                } else {
                    self.rolling_mb_s * 0.6 + inst * 0.4
                };
                self.last_bytes = bytes_now;
                self.last_sample_time = Some(now);
            }
        } else {
            self.last_bytes = bytes_now;
            self.last_sample_time = Some(now);
            self.rolling_mb_s = fallback_mb_s;
        }
        if self.rolling_mb_s > 0.0 {
            self.rolling_mb_s
        } else {
            fallback_mb_s
        }
    }

    fn should_render(&mut self, entry_index: usize, force: bool) -> bool {
        if self.mode == ProgressMode::Quiet {
            return false;
        }
        if force || self.last_render.is_none() {
            self.last_render = Some(Instant::now());
            self.last_entry_index = entry_index;
            return true;
        }
        let elapsed = self.last_render.unwrap().elapsed();
        let interval = match self.mode {
            ProgressMode::Tty => self.throttle_tty,
            ProgressMode::Plain => self.throttle_plain,
            ProgressMode::Jsonl => self.throttle_jsonl,
            ProgressMode::Quiet => return false,
        };
        if elapsed >= interval
            || (self.mode == ProgressMode::Plain
                && entry_index != self.last_entry_index
                && elapsed >= Duration::from_secs(1))
        {
            self.last_render = Some(Instant::now());
            self.last_entry_index = entry_index;
            true
        } else {
            false
        }
    }

    pub fn format_extraction_line(p: &ExtractionProgress, speed_mb_s: f64) -> String {
        let ext_pct = if p.total_uncompressed_bytes > 0 {
            (p.bytes_extracted as f64 / p.total_uncompressed_bytes as f64 * 100.0).min(100.0)
        } else if p.total_entries > 0 {
            (p.current_entry_index as f64 / p.total_entries as f64 * 100.0).min(100.0)
        } else {
            100.0
        };
        let remaining = p.total_uncompressed_bytes.saturating_sub(p.bytes_extracted);
        let eta = format_eta(remaining, speed_mb_s * 1_048_576.0);
        let bar = format_bar(ext_pct, 16);

        let rec_part = if p.total_compressed_bytes > 0 && p.reclaimed_archive_bytes > 0 {
            let rec_pct = (p.reclaimed_archive_bytes as f64 / p.total_compressed_bytes as f64
                * 100.0)
                .min(100.0);
            format!(
                " | Rec {:>5.1}% (archive {})",
                rec_pct,
                format_short_bytes(p.archive_physical_bytes)
            )
        } else {
            String::new()
        };

        let space_part = match (p.net_overhead_bytes, p.free_bytes) {
            (Some(ov), Some(free)) => {
                let cap_s = p
                    .max_disk_overhead
                    .map(|c| format!("/{}", format_short_bytes(c)))
                    .unwrap_or_default();
                let floor_s = p
                    .min_free_bytes
                    .map(|f| format!(" (min {})", format_short_bytes(f)))
                    .unwrap_or_default();
                format!(
                    " | Ov {}{} | Free {}{}",
                    format_short_bytes(ov),
                    cap_s,
                    format_short_bytes(free),
                    floor_s
                )
            }
            (None, Some(free)) => format!(" | Free {}", format_short_bytes(free)),
            _ => String::new(),
        };

        let entry_pct = if p.current_entry_total_bytes > 0 {
            format!(
                " ({:.0}%)",
                (p.current_entry_bytes as f64 / p.current_entry_total_bytes as f64 * 100.0)
                    .min(100.0)
            )
        } else {
            String::new()
        };

        format!(
            "{} {:>5.1}% {}/{} | {:.1} MB/s ETA {}{}{} | [{}/{}] {}{}",
            bar,
            ext_pct,
            format_short_bytes(p.bytes_extracted),
            format_short_bytes(p.total_uncompressed_bytes),
            speed_mb_s,
            eta,
            rec_part,
            space_part,
            p.current_entry_index,
            p.total_entries,
            truncate_name(&p.current_entry_name, 26),
            entry_pct
        )
    }

    pub fn format_extraction_jsonl(p: &ExtractionProgress, speed_mb_s: f64) -> String {
        let pct = if p.total_uncompressed_bytes > 0 {
            (p.bytes_extracted as f64 / p.total_uncompressed_bytes as f64 * 100.0).min(100.0)
        } else {
            100.0
        };
        let remaining = p.total_uncompressed_bytes.saturating_sub(p.bytes_extracted);
        let eta_secs = if speed_mb_s > 0.0 {
            Some((remaining as f64 / 1_048_576.0) / speed_mb_s)
        } else {
            None
        };
        serde_json::json!({
            "event": "progress",
            "phase": "extract",
            "entry_index": p.current_entry_index,
            "total_entries": p.total_entries,
            "current_entry": p.current_entry_name,
            "current_entry_bytes": p.current_entry_bytes,
            "current_entry_total_bytes": p.current_entry_total_bytes,
            "extracted_bytes": p.bytes_extracted,
            "total_bytes": p.total_uncompressed_bytes,
            "percent": (pct * 10.0).round() / 10.0,
            "reclaimed_bytes": p.reclaimed_archive_bytes,
            "total_compressed_bytes": p.total_compressed_bytes,
            "archive_physical_bytes": p.archive_physical_bytes,
            "free_bytes": p.free_bytes,
            "net_overhead_bytes": p.net_overhead_bytes,
            "min_free_bytes": p.min_free_bytes,
            "max_disk_overhead": p.max_disk_overhead,
            "throughput_mb_s": (speed_mb_s * 10.0).round() / 10.0,
            "eta_secs": eta_secs.map(|v| (v * 10.0).round() / 10.0),
            "elapsed_secs": (p.elapsed_secs * 100.0).round() / 100.0,
        })
        .to_string()
    }

    pub fn render_extraction(&mut self, p: &ExtractionProgress) {
        let speed = self.update_rolling_speed(p.bytes_extracted, p.throughput_mb_per_sec);
        let force = p.current_entry_index == p.total_entries
            && p.bytes_extracted >= p.total_uncompressed_bytes;
        if !self.should_render(p.current_entry_index, force) {
            return;
        }
        match self.mode {
            ProgressMode::Quiet => {}
            ProgressMode::Jsonl => {
                println!("{}", Self::format_extraction_jsonl(p, speed));
                let _ = io::stdout().flush();
            }
            ProgressMode::Tty => {
                let line = Self::format_extraction_line(p, speed);
                eprint!("\r\x1b[2K{}", line);
                let _ = io::stderr().flush();
                self.tty_line_active = true;
            }
            ProgressMode::Plain => {
                eprintln!("{}", Self::format_extraction_line(p, speed));
            }
        }
    }

    pub fn render_extraction_done(&mut self, summary: &ExtractionSummary) {
        self.clear_tty_line();
        if self.mode == ProgressMode::Jsonl {
            let line = serde_json::json!({
                "event": "complete",
                "phase": "extract",
                "job_id": summary.job_id,
                "extracted_files": summary.extracted_files,
                "created_directories": summary.created_directories,
                "skipped_files": summary.skipped_files,
                "filtered_out_entries": summary.filtered_out_entries,
                "dry_run": summary.dry_run,
                "total_uncompressed_bytes": summary.total_uncompressed_bytes,
                "reclaimed_archive_bytes": summary.reclaimed_archive_bytes,
                "peak_disk_footprint_bytes": summary.peak_disk_footprint_bytes,
                "baseline_free_bytes": summary.baseline_free_bytes,
                "min_free_bytes_observed": summary.min_free_bytes_observed,
                "final_free_bytes": summary.final_free_bytes,
                "peak_net_overhead_bytes": summary.peak_net_overhead_bytes,
                "final_archive_physical_bytes": summary.final_archive_physical_bytes,
                "archive_deleted": summary.archive_deleted,
                "diagnostic_hint": summary.diagnostic_hint,
                "throughput_mb_s": (summary.throughput_mb_per_sec * 10.0).round() / 10.0,
                "elapsed_secs": (summary.elapsed_secs * 100.0).round() / 100.0,
            })
            .to_string();
            println!("{}", line);
            let _ = io::stdout().flush();
        }
    }

    pub fn format_verify_line(p: &VerifyProgress, speed_mb_s: f64) -> String {
        let pct = if p.total_bytes > 0 {
            (p.bytes_verified as f64 / p.total_bytes as f64 * 100.0).min(100.0)
        } else if p.total_entries > 0 {
            (p.entry_index as f64 / p.total_entries as f64 * 100.0).min(100.0)
        } else {
            100.0
        };
        let remaining = p.total_bytes.saturating_sub(p.bytes_verified);
        let eta = format_eta(remaining, speed_mb_s * 1_048_576.0);
        format!(
            "Verify {} {:>5.1}% {}/{} | {:.1} MB/s ETA {} | pass={} fail={} | [{}/{}] {}",
            format_bar(pct, 16),
            pct,
            format_short_bytes(p.bytes_verified),
            format_short_bytes(p.total_bytes),
            speed_mb_s,
            eta,
            p.passed_count,
            p.failed_count,
            p.entry_index,
            p.total_entries,
            truncate_name(&p.current_entry_name, 26)
        )
    }

    pub fn render_verify(&mut self, p: &VerifyProgress) {
        let avg = if p.elapsed_secs > 0.0 {
            (p.bytes_verified as f64 / 1_048_576.0) / p.elapsed_secs
        } else {
            0.0
        };
        let speed = self.update_rolling_speed(p.bytes_verified, avg);
        let force = p.entry_index == p.total_entries && p.bytes_verified >= p.total_bytes;
        if !self.should_render(p.entry_index, force) {
            return;
        }
        match self.mode {
            ProgressMode::Quiet => {}
            ProgressMode::Jsonl => {
                let pct = if p.total_bytes > 0 {
                    (p.bytes_verified as f64 / p.total_bytes as f64 * 100.0).min(100.0)
                } else {
                    100.0
                };
                let line = serde_json::json!({
                    "event": "progress",
                    "phase": "verify",
                    "entry_index": p.entry_index,
                    "total_entries": p.total_entries,
                    "current_entry": p.current_entry_name,
                    "bytes_verified": p.bytes_verified,
                    "total_bytes": p.total_bytes,
                    "percent": (pct * 10.0).round() / 10.0,
                    "passed_count": p.passed_count,
                    "failed_count": p.failed_count,
                    "throughput_mb_s": (speed * 10.0).round() / 10.0,
                    "elapsed_secs": (p.elapsed_secs * 100.0).round() / 100.0,
                })
                .to_string();
                println!("{}", line);
                let _ = io::stdout().flush();
            }
            ProgressMode::Tty => {
                let line = Self::format_verify_line(p, speed);
                eprint!("\r\x1b[2K{}", line);
                let _ = io::stderr().flush();
                self.tty_line_active = true;
            }
            ProgressMode::Plain => {
                eprintln!("{}", Self::format_verify_line(p, speed));
            }
        }
    }

    pub fn render_verify_done(
        &mut self,
        job_id: &str,
        total_entries: usize,
        total_bytes: u64,
        failures_count: usize,
        elapsed_secs: f64,
    ) {
        self.clear_tty_line();
        if self.mode == ProgressMode::Jsonl {
            let line = serde_json::json!({
                "event": "complete",
                "phase": "verify",
                "job_id": job_id,
                "total_verified_entries": total_entries,
                "total_bytes": total_bytes,
                "failures_count": failures_count,
                "elapsed_secs": (elapsed_secs * 100.0).round() / 100.0,
            })
            .to_string();
            println!("{}", line);
            let _ = io::stdout().flush();
        }
    }

    pub fn clear_tty_line(&mut self) {
        if self.tty_line_active {
            eprint!("\r\x1b[2K");
            let _ = io::stderr().flush();
            self.tty_line_active = false;
        }
    }
}

impl Drop for ProgressRenderer {
    fn drop(&mut self) {
        self.clear_tty_line();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_bar_and_eta_and_bytes() {
        assert_eq!(format_bar(0.0, 10), "[----------]");
        assert_eq!(format_bar(50.0, 10), "[#####-----]");
        assert_eq!(format_bar(100.0, 10), "[##########]");
        assert_eq!(format_bar(150.0, 10), "[##########]");
        assert_eq!(format_eta(0, 100.0), "0s");
        assert_eq!(format_eta(100, 0.0), "--");
        assert_eq!(format_eta(45, 1.0), "45s");
        assert_eq!(format_eta(125, 1.0), "2m 05s");
        assert_eq!(format_eta(3725, 1.0), "1h 02m");
        assert_eq!(format_short_bytes(512), "512 B");
        assert_eq!(format_short_bytes(5 * 1024 * 1024 * 1024), "5.00 GiB");
        assert_eq!(format_short_bytes(32 * 1024 * 1024), "32.0 MiB");
    }

    #[test]
    fn test_extraction_jsonl_and_line_formatting() {
        let p = ExtractionProgress {
            current_entry_index: 76,
            total_entries: 154,
            current_entry_name: "GTA VI/levels.rpf".to_string(),
            bytes_extracted: 100 * 1024 * 1024,
            total_uncompressed_bytes: 200 * 1024 * 1024,
            sparse_bytes_saved: 0,
            reclaimed_archive_bytes: 95 * 1024 * 1024,
            peak_disk_footprint_bytes: 105 * 1024 * 1024,
            throughput_mb_per_sec: 50.0,
            total_compressed_bytes: 190 * 1024 * 1024,
            archive_physical_bytes: 95 * 1024 * 1024,
            current_entry_bytes: 25 * 1024 * 1024,
            current_entry_total_bytes: 50 * 1024 * 1024,
            free_bytes: Some(20 * 1024 * 1024 * 1024),
            net_overhead_bytes: Some(5 * 1024 * 1024 * 1024),
            min_free_bytes: Some(5 * 1024 * 1024 * 1024),
            max_disk_overhead: Some(20 * 1024 * 1024 * 1024),
            elapsed_secs: 2.0,
            archive_file_size: 200 * 1024 * 1024,
            central_directory_offset: 199 * 1024 * 1024,
            central_directory_size: 1024 * 1024,
            active_read_range: None,
            reclaimed_ranges: Vec::new(),
            crc_failures: 0,
            is_paused: false,
        };

        let line = ProgressRenderer::format_extraction_line(&p, 50.0);
        assert!(line.contains("50.0%"));
        assert!(line.contains("levels.rpf"));
        assert!(line.contains("Rec"));
        assert!(line.contains("(archive "));
        assert!(!line.contains("(zip "));
        assert!(line.contains("Free"));

        let jsonl = ProgressRenderer::format_extraction_jsonl(&p, 50.0);
        let parsed: serde_json::Value = serde_json::from_str(&jsonl).unwrap();
        assert_eq!(parsed["event"], "progress");
        assert_eq!(parsed["phase"], "extract");
        assert_eq!(parsed["entry_index"], 76);
        assert_eq!(parsed["reclaimed_bytes"], 95 * 1024 * 1024);
    }
}
