use crate::archive::ArchiveInspector;
use anyhow::Result;
use std::path::Path;

pub fn format_bytes(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = KB * 1024;
    const GB: u64 = MB * 1024;

    if bytes >= GB {
        format!("{:.2} GB ({} B)", bytes as f64 / GB as f64, bytes)
    } else if bytes >= MB {
        format!("{:.2} MB ({} B)", bytes as f64 / MB as f64, bytes)
    } else if bytes >= KB {
        format!("{:.2} KB ({} B)", bytes as f64 / KB as f64, bytes)
    } else {
        format!("{} B", bytes)
    }
}

pub fn run_inspect(archive_path: &Path, json: bool, limit: Option<usize>) -> Result<()> {
    run_inspect_with_password(archive_path, json, limit, None)
}

pub fn run_inspect_with_password(
    archive_path: &Path,
    json: bool,
    limit: Option<usize>,
    password: Option<&[u8]>,
) -> Result<()> {
    let inspection = ArchiveInspector::inspect_with_password(archive_path, password)?;

    if json {
        let mut val = serde_json::to_value(&inspection)?;
        if let Some(obj) = val.as_object_mut() {
            obj.insert(
                "tail_truncate_supported".to_string(),
                serde_json::Value::Bool(inspection.tail_truncate_supported()),
            );
        }
        let json_str = serde_json::to_string_pretty(&val)?;
        println!("{}", json_str);
        return Ok(());
    }

    let format_label = if inspection.format.is_zip() && inspection.is_zip64 {
        "Zip64"
    } else {
        inspection.format.display_name()
    };

    let crc32_count = inspection
        .entries
        .iter()
        .filter(|e| !e.is_dir && e.has_crc32)
        .count();
    let blake2sp_count = inspection
        .entries
        .iter()
        .filter(|e| !e.is_dir && e.blake2sp.is_some())
        .count();
    let file_count = inspection.entries.iter().filter(|e| !e.is_dir).count();
    let show_checksum_col = inspection.format.is_rar()
        || inspection.format.is_tar()
        || inspection.format.is_sevenz()
        || inspection
            .entries
            .iter()
            .any(|e| !e.has_crc32 || e.blake2sp.is_some());

    println!("================================================================================");
    println!("                           UNPACKR ARCHIVE INSPECTION                           ");
    println!("================================================================================");
    println!("Archive Path:         {}", inspection.path.display());
    println!("Format:               {}", format_label);
    println!(
        "Logical File Size:    {}",
        format_bytes(inspection.file_size)
    );
    println!("Archive Identity:     {}", inspection.identity);
    println!("Total Entries:        {}", inspection.total_entries);
    println!(
        "Uncompressed Data:    {}",
        format_bytes(inspection.total_uncompressed_size)
    );
    println!(
        "Compressed Data:      {}",
        format_bytes(inspection.total_compressed_size)
    );
    if inspection.format.is_rar() {
        let ceiling = inspection
            .reclaim_ceiling_offset
            .unwrap_or(inspection.central_directory_offset);
        println!("Metadata Ceiling:     0x{:08X} ({})", ceiling, ceiling);
        println!(
            "Solid Archive:        {}",
            if inspection.is_solid { "Yes" } else { "No" }
        );
        if inspection.is_multi_volume {
            println!(
                "Multi-Volume:         Yes ({} volumes)",
                inspection.volumes.len()
            );
        } else {
            println!("Multi-Volume:         No");
        }
        println!(
            "Encrypted Headers:    {}",
            if inspection.has_encrypted_headers {
                "Yes"
            } else {
                "No"
            }
        );
    } else if inspection.format.is_zip() {
        println!(
            "Central Dir Offset:   0x{:08X} ({})",
            inspection.central_directory_offset, inspection.central_directory_offset
        );
        println!(
            "Central Dir Size:     {}",
            format_bytes(inspection.central_directory_size)
        );
        println!(
            "Zip64 Extended:       {}",
            if inspection.is_zip64 { "Yes" } else { "No" }
        );
        println!(
            "Tail Truncate:        {}",
            if inspection.tail_truncate_supported() {
                "Yes"
            } else {
                "No"
            }
        );
    } else if inspection.format.is_sevenz() {
        println!(
            "Solid Archive:        {}",
            if inspection.is_solid { "Yes" } else { "No" }
        );
        println!(
            "Encrypted Headers:    {}",
            if inspection.has_encrypted_headers {
                "Yes"
            } else {
                "No"
            }
        );
    } else if inspection.format.is_tar() {
        println!("Container Stream:     {}", inspection.format.display_name());
    }
    if show_checksum_col {
        println!(
            "Checksums:            CRC-32 ({}/{}), BLAKE2sp ({}/{})",
            crc32_count, file_count, blake2sp_count, file_count
        );
    }
    println!(
        "Overlapping Streams:  {}",
        if inspection.has_overlapping_entries {
            "WARNING: Yes (in-place reclamation forbidden)"
        } else if inspection.reclaim_supported {
            "No (safe for reclamation)"
        } else {
            "No"
        }
    );
    println!(
        "Reclaim Support:      entry={}, stream={}",
        if inspection.reclaim_supported {
            "yes"
        } else {
            "no"
        },
        if inspection.stream_reclaim_supported {
            "yes"
        } else {
            "no"
        }
    );
    if let Some(ref reason) = inspection.reclaim_blocked_reason {
        println!("Reclaim Blocked:      {}", reason);
    }
    println!("--------------------------------------------------------------------------------");
    if show_checksum_col {
        println!(
            "{:<5} {:<32} {:<10} {:<12} {:<12} {:<8} {:<14} {:<10}",
            "IDX",
            "PATH",
            "METHOD",
            "COMPRESSED",
            "UNCOMPRESSED",
            "SAVINGS",
            "CHECKSUM",
            "DATA OFFSET"
        );
    } else {
        println!(
            "{:<5} {:<32} {:<10} {:<12} {:<12} {:<8} {:<10} {:<10}",
            "IDX",
            "PATH",
            "METHOD",
            "COMPRESSED",
            "UNCOMPRESSED",
            "SAVINGS",
            "CRC-32",
            "DATA OFFSET"
        );
    }
    println!("--------------------------------------------------------------------------------");

    let max_display = limit.unwrap_or(inspection.entries.len());
    for entry in inspection.entries.iter().take(max_display) {
        let char_count = entry.name.chars().count();
        let display_name = if char_count > 30 {
            let tail: String = entry.name.chars().skip(char_count - 27).collect();
            format!("...{}", tail)
        } else {
            entry.name.clone()
        };

        let method_str = entry.compression_method.as_str();
        let comp_str = format_bytes(entry.compressed_size);
        let uncomp_str = format_bytes(entry.uncompressed_size);

        if show_checksum_col {
            let checksum_str = match (entry.has_crc32, entry.blake2sp) {
                (true, Some(_)) => format!("0x{:08X}+B2", entry.crc32),
                (true, None) => format!("0x{:08X}", entry.crc32),
                (false, Some(hash)) => format!(
                    "B2:{:02x}{:02x}{:02x}{:02x}",
                    hash[0], hash[1], hash[2], hash[3]
                ),
                (false, None) => "none".to_string(),
            };
            println!(
                "{:<5} {:<32} {:<10} {:<12} {:<12} {:>6.1}%  {:<14} 0x{:08X}",
                entry.index,
                display_name,
                method_str,
                comp_str.split_whitespace().next().unwrap_or("-"),
                uncomp_str.split_whitespace().next().unwrap_or("-"),
                entry.savings_ratio(),
                checksum_str,
                entry.data_offset
            );
        } else {
            println!(
                "{:<5} {:<32} {:<10} {:<12} {:<12} {:>6.1}%  0x{:08X} 0x{:08X}",
                entry.index,
                display_name,
                method_str,
                comp_str.split_whitespace().next().unwrap_or("-"),
                uncomp_str.split_whitespace().next().unwrap_or("-"),
                entry.savings_ratio(),
                entry.crc32,
                entry.data_offset
            );
        }
    }

    if inspection.entries.len() > max_display {
        println!(
            "... and {} more entries (use --limit 0 to show all)",
            inspection.entries.len() - max_display
        );
    }

    println!("================================================================================");
    Ok(())
}
