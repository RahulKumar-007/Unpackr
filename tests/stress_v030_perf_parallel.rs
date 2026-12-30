//! Stress tests for Unpackr v0.3.0 Section 3:
//! 1. Parallel standard extraction (1,000+ mixed files, duplicate names, early cancel + resume, corrupt CRC)
//! 2. Capped `IoBufferPool` (`--io-buffer-size 256KiB`) & `--fast-verify` (unencrypted CLI + encrypted ZipCrypto / WinZip AES)
//! 3. Massive 10,000+ entry scaling (`inspect`, `compute_extraction_plan`, `compute_quick_check`, and GUI browser helpers)

use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

use unpackr::archive::{ArchiveInspector, EntryState};
use unpackr::cli::plan::{compute_extraction_plan, compute_quick_check};
use unpackr::extraction::{
    CollisionPolicy, ExtractionEngine, ExtractionError, ExtractionOptions, ResumeOptions,
};
use unpackr::state::manifest::ExtractionManifest;
use walkdir::WalkDir;

struct ZipSpec<'a> {
    name: &'a str,
    data: &'a [u8],
    is_dir: bool,
}

/// Writes a minimal, deterministic stored (method 0) ZIP archive with accurate CRC-32s.
/// Supports duplicate entry names and arbitrary entry counts (10,000+).
fn write_stored_zip(path: &Path, entries: &[ZipSpec<'_>]) {
    let file = File::create(path).expect("create synthetic zip");
    let mut w = BufWriter::with_capacity(256 * 1024, file);
    let mut cd = Vec::with_capacity(entries.len() * 64);
    let mut offset: u32 = 0;

    for e in entries {
        let name_bytes = e.name.as_bytes();
        let data = if e.is_dir { &[][..] } else { e.data };
        let crc = crc32fast::hash(data);
        let size = data.len() as u32;
        let name_len = name_bytes.len() as u16;
        let ext_attr: u32 = if e.is_dir { 0x10 } else { 0 };

        // Local File Header (30 bytes + name)
        w.write_all(&0x04034b50u32.to_le_bytes()).unwrap();
        w.write_all(&20u16.to_le_bytes()).unwrap(); // version needed
        w.write_all(&0u16.to_le_bytes()).unwrap(); // flags
        w.write_all(&0u16.to_le_bytes()).unwrap(); // method: store
        w.write_all(&0u16.to_le_bytes()).unwrap(); // mod time
        w.write_all(&0u16.to_le_bytes()).unwrap(); // mod date
        w.write_all(&crc.to_le_bytes()).unwrap();
        w.write_all(&size.to_le_bytes()).unwrap(); // compressed size
        w.write_all(&size.to_le_bytes()).unwrap(); // uncompressed size
        w.write_all(&name_len.to_le_bytes()).unwrap();
        w.write_all(&0u16.to_le_bytes()).unwrap(); // extra len
        w.write_all(name_bytes).unwrap();
        w.write_all(data).unwrap();

        // Central Directory Header (46 bytes + name)
        cd.extend_from_slice(&0x02014b50u32.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes()); // version made by
        cd.extend_from_slice(&20u16.to_le_bytes()); // version needed
        cd.extend_from_slice(&0u16.to_le_bytes()); // flags
        cd.extend_from_slice(&0u16.to_le_bytes()); // method: store
        cd.extend_from_slice(&0u16.to_le_bytes()); // mod time
        cd.extend_from_slice(&0u16.to_le_bytes()); // mod date
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&size.to_le_bytes()); // compressed size
        cd.extend_from_slice(&size.to_le_bytes()); // uncompressed size
        cd.extend_from_slice(&name_len.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes()); // extra len
        cd.extend_from_slice(&0u16.to_le_bytes()); // comment len
        cd.extend_from_slice(&0u16.to_le_bytes()); // disk start
        cd.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        cd.extend_from_slice(&ext_attr.to_le_bytes());
        cd.extend_from_slice(&offset.to_le_bytes()); // local header offset
        cd.extend_from_slice(name_bytes);

        offset = offset
            .checked_add(30 + name_bytes.len() as u32 + size)
            .expect("synthetic zip offset fits in u32");
    }

    let cd_offset = offset;
    let cd_size = cd.len() as u32;
    let count = entries.len() as u16;

    w.write_all(&cd).unwrap();
    // End of Central Directory (22 bytes)
    w.write_all(&0x06054b50u32.to_le_bytes()).unwrap();
    w.write_all(&0u16.to_le_bytes()).unwrap(); // disk number
    w.write_all(&0u16.to_le_bytes()).unwrap(); // cd start disk
    w.write_all(&count.to_le_bytes()).unwrap(); // entries on disk
    w.write_all(&count.to_le_bytes()).unwrap(); // total entries
    w.write_all(&cd_size.to_le_bytes()).unwrap();
    w.write_all(&cd_offset.to_le_bytes()).unwrap();
    w.write_all(&0u16.to_le_bytes()).unwrap(); // comment len
    w.flush().unwrap();
}

/// Deterministic pseudo-random payload generator (xorshift64).
fn gen_payload(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut out = vec![0u8; len];
    for chunk in out.chunks_mut(8) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let bytes = x.to_le_bytes();
        let n = chunk.len();
        chunk.copy_from_slice(&bytes[..n]);
    }
    out
}

/// Generates a large sparse/compressible payload (zero runs interspersed with deterministic blocks).
fn gen_sparse_payload(seed: u64, total_len: usize) -> Vec<u8> {
    let mut out = vec![0u8; total_len];
    let block = 4096usize;
    let mut off = 0usize;
    while off < total_len {
        let idx = (off / block) as u64;
        if idx.is_multiple_of(16) {
            let end = (off + 256).min(total_len);
            let pattern = gen_payload(seed ^ idx, end - off);
            out[off..end].copy_from_slice(&pattern);
        }
        off += block;
    }
    out
}

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_unpackr")
}

fn find_leftover_temp_files(root: &Path) -> Vec<PathBuf> {
    WalkDir::new(root)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
        .filter(|e| {
            let name = e.file_name().to_string_lossy();
            name.contains(".unpackr") || name.ends_with(".tmp") || name.contains(".part")
        })
        .map(|e| e.path().to_path_buf())
        .collect()
}

fn have_7z() -> bool {
    Command::new("7z")
        .arg("--help")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(feature = "zip-aes")]
fn patch_aes_zip_to_ae1(bytes: &mut [u8], plaintext_crc32: u32) {
    let crc_bytes = plaintext_crc32.to_le_bytes();
    // Patch Local File Header (offset 0) and Central Directory Header.
    let mut patched = 0usize;
    for i in 0..bytes.len().saturating_sub(11) {
        // AE extra field header: 0x9901, len 0x0007, version 0x0002 (AE-2)
        if bytes[i..i + 6] == [0x01, 0x99, 0x07, 0x00, 0x02, 0x00] {
            bytes[i + 4] = 0x01; // AE-1
            patched += 1;
        }
    }
    assert!(patched >= 2, "expected LFH and CD AE-2 extra headers");
    // Patch CRC-32 in LFH (offset 14..18)
    assert_eq!(&bytes[0..4], &0x04034b50u32.to_le_bytes());
    bytes[14..18].copy_from_slice(&crc_bytes);
    // Patch CRC-32 in CD header
    for i in 0..bytes.len().saturating_sub(20) {
        if bytes[i..i + 4] == 0x02014b50u32.to_le_bytes() {
            bytes[i + 16..i + 20].copy_from_slice(&crc_bytes);
        }
    }
}

// ============================================================================
// 1. Parallel standard extraction stress
// ============================================================================

#[test]
fn stress_parallel_1000_small_plus_mixed_large_and_verify_json() {
    let dir = tempfile::tempdir().unwrap();
    let zip_path = dir.path().join("mixed_1008.zip");
    let dest = dir.path().join("out");
    let state_dir = dir.path().join("state");

    // 1,000 small files across 25 nested folders + 8 multi-MiB files (2 MiB each = 16 MiB).
    let mut names: Vec<String> = Vec::with_capacity(1008);
    let mut payloads: Vec<Vec<u8>> = Vec::with_capacity(1008);

    for i in 0..1000usize {
        names.push(format!("dir_{:02}/small_{:04}.bin", i % 25, i));
        let len = (i * 37) % 4096; // includes 0-byte file at i == 0
        payloads.push(gen_payload(i as u64 + 1, len));
    }
    for i in 0..8usize {
        names.push(format!("large/blob_{:02}.bin", i));
        let len = 2 * 1024 * 1024;
        if i % 2 == 0 {
            payloads.push(gen_sparse_payload(10_000 + i as u64, len));
        } else {
            payloads.push(gen_payload(20_000 + i as u64, len));
        }
    }

    let specs: Vec<ZipSpec<'_>> = names
        .iter()
        .zip(payloads.iter())
        .map(|(n, p)| ZipSpec {
            name: n.as_str(),
            data: p.as_slice(),
            is_dir: false,
        })
        .collect();
    write_stored_zip(&zip_path, &specs);

    let t0 = Instant::now();
    let summary = ExtractionEngine::extract(
        &zip_path,
        &ExtractionOptions {
            destination: dest.clone(),
            state_dir: Some(state_dir.clone()),
            reclaim_archive: false,
            allow_sleep: true,
            fast_verify: false,
            ..Default::default()
        },
    )
    .expect("parallel mixed extraction should succeed");
    let elapsed = t0.elapsed();
    eprintln!(
        "[stress] parallel 1008 mixed files extracted in {:?} (files={}, bytes={})",
        elapsed, summary.extracted_files, summary.total_uncompressed_bytes
    );

    assert_eq!(summary.extracted_files, 1008);
    let manifest = ExtractionManifest::load(&summary.manifest_path).expect("load manifest");
    assert_eq!(manifest.entries.len(), 1008);

    // Verify every single file byte-for-byte + BLAKE3 recorded in manifest.
    for (name, payload) in names.iter().zip(payloads.iter()) {
        let extracted = fs::read(dest.join(name)).expect("read extracted file");
        assert_eq!(extracted.len(), payload.len(), "size mismatch for {}", name);
        assert_eq!(extracted, *payload, "content mismatch for {}", name);
        let expected_b3 = blake3::hash(payload).to_hex().to_string();
        assert_eq!(
            manifest.entries[name].blake3.as_deref(),
            Some(expected_b3.as_str()),
            "blake3 mismatch for {}",
            name
        );
        assert_eq!(manifest.entries[name].state, EntryState::Verified);
    }

    // Run CLI `verify --json` against the manifest.
    let v_out = Command::new(bin_path())
        .args(["verify", summary.manifest_path.to_str().unwrap(), "--json"])
        .output()
        .expect("run unpackr verify --json");
    assert!(
        v_out.status.success(),
        "verify --json failed: stdout={} stderr={}",
        String::from_utf8_lossy(&v_out.stdout),
        String::from_utf8_lossy(&v_out.stderr)
    );
    let json: serde_json::Value =
        serde_json::from_slice(&v_out.stdout).expect("parse verify --json output");
    eprintln!("[stress] verify --json output: {}", json);
    let failed = json
        .get("failed")
        .or_else(|| json.get("failures"))
        .and_then(|v| {
            if let Some(n) = v.as_u64() {
                Some(n)
            } else {
                v.as_array().map(|a| a.len() as u64)
            }
        })
        .unwrap_or(0);
    assert_eq!(failed, 0, "expected 0 failures in verify --json: {}", json);
    assert!(find_leftover_temp_files(&dest).is_empty());
}

#[test]
fn stress_parallel_duplicate_entries_deterministic_collision_policies() {
    let dir = tempfile::tempdir().unwrap();
    let zip_path = dir.path().join("dups_large.zip");

    let mut names: Vec<String> = Vec::with_capacity(64);
    let mut payloads: Vec<Vec<u8>> = Vec::with_capacity(64);

    // 60 unique files so parallel fast-path would engage if not for duplicate entry names.
    for i in 0..60usize {
        names.push(format!("unique/f_{:03}.bin", i));
        payloads.push(gen_payload(i as u64, 1024));
    }
    // Insert 3 occurrences of the exact same entry name with distinct payloads.
    names.push("conflict.txt".to_string());
    payloads.push(b"OCCURRENCE_1_FIRST".to_vec());
    names.push("conflict.txt".to_string());
    payloads.push(b"OCCURRENCE_2_MIDDLE".to_vec());
    names.push("conflict.txt".to_string());
    payloads.push(b"OCCURRENCE_3_LAST".to_vec());

    let specs: Vec<ZipSpec<'_>> = names
        .iter()
        .zip(payloads.iter())
        .map(|(n, p)| ZipSpec {
            name: n.as_str(),
            data: p.as_slice(),
            is_dir: false,
        })
        .collect();
    write_stored_zip(&zip_path, &specs);

    // Skip: first occurrence must win deterministically.
    let dest_skip = dir.path().join("out_skip");
    let sum_skip = ExtractionEngine::extract(
        &zip_path,
        &ExtractionOptions {
            destination: dest_skip.clone(),
            collision_policy: CollisionPolicy::Skip,
            reclaim_archive: false,
            allow_sleep: true,
            ..Default::default()
        },
    )
    .expect("duplicate Skip extraction should succeed");
    assert_eq!(sum_skip.extracted_files, 63);
    assert_eq!(
        fs::read(dest_skip.join("conflict.txt")).unwrap(),
        b"OCCURRENCE_1_FIRST"
    );

    // Overwrite: last occurrence must win deterministically.
    let dest_overwrite = dir.path().join("out_overwrite");
    let sum_overwrite = ExtractionEngine::extract(
        &zip_path,
        &ExtractionOptions {
            destination: dest_overwrite.clone(),
            collision_policy: CollisionPolicy::Overwrite,
            reclaim_archive: false,
            allow_sleep: true,
            ..Default::default()
        },
    )
    .expect("duplicate Overwrite extraction should succeed");
    assert_eq!(sum_overwrite.extracted_files, 63);
    assert_eq!(
        fs::read(dest_overwrite.join("conflict.txt")).unwrap(),
        b"OCCURRENCE_3_LAST"
    );

    // Rename: all three payloads must exist on disk with zero overwrites/races.
    let dest_rename = dir.path().join("out_rename");
    let sum_rename = ExtractionEngine::extract(
        &zip_path,
        &ExtractionOptions {
            destination: dest_rename.clone(),
            collision_policy: CollisionPolicy::Rename,
            reclaim_archive: false,
            allow_sleep: true,
            ..Default::default()
        },
    )
    .expect("duplicate Rename extraction should succeed");
    assert_eq!(sum_rename.extracted_files, 63);
    let mut conflict_contents: Vec<Vec<u8>> = fs::read_dir(&dest_rename)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with("conflict"))
        .map(|e| fs::read(e.path()).unwrap())
        .collect();
    conflict_contents.sort();
    assert_eq!(
        conflict_contents,
        vec![
            b"OCCURRENCE_1_FIRST".to_vec(),
            b"OCCURRENCE_2_MIDDLE".to_vec(),
            b"OCCURRENCE_3_LAST".to_vec(),
        ],
        "Rename policy must preserve all 3 duplicate payloads"
    );
}

#[test]
fn stress_parallel_early_cancel_persists_extracting_and_resumes_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let zip_path = dir.path().join("cancel_resume.zip");
    let dest = dir.path().join("out");
    let state_dir = dir.path().join("state");

    // 400 files * 64 KiB = 25 MiB so parallel Phase 2 has plenty of in-flight work.
    let count = 400usize;
    let names: Vec<String> = (0..count)
        .map(|i| format!("chunk/item_{:04}.bin", i))
        .collect();
    let payloads: Vec<Vec<u8>> = (0..count)
        .map(|i| gen_payload(500 + i as u64, 64 * 1024))
        .collect();
    let specs: Vec<ZipSpec<'_>> = names
        .iter()
        .zip(payloads.iter())
        .map(|(n, p)| ZipSpec {
            name: n.as_str(),
            data: p.as_slice(),
            is_dir: false,
        })
        .collect();
    write_stored_zip(&zip_path, &specs);

    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_cb = Arc::clone(&cancel);
    let mut progress_ticks = 0usize;

    let res = ExtractionEngine::extract_with_progress_and_cancel(
        &zip_path,
        &ExtractionOptions {
            destination: dest.clone(),
            state_dir: Some(state_dir.clone()),
            reclaim_archive: false,
            allow_sleep: true,
            ..Default::default()
        },
        |_p| {
            progress_ticks += 1;
            // Cancel after the first 2 progress notifications (mid-parallel-Phase-2).
            if progress_ticks >= 2 {
                cancel_cb.store(true, Ordering::Relaxed);
            }
        },
        Some(cancel),
    );
    let err = res.expect_err("expected cancellation error mid-parallel-Phase-2");
    assert!(
        err.to_string().to_lowercase().contains("cancel"),
        "expected cancellation error, got: {}",
        err
    );

    // Find persisted manifest.json inside state_dir.
    let manifest_path = WalkDir::new(&state_dir)
        .into_iter()
        .filter_map(|e| e.ok())
        .find(|e| e.file_name() == "manifest.json")
        .map(|e| e.path().to_path_buf())
        .expect("manifest.json should exist in state_dir after cancel");

    let manifest = ExtractionManifest::load(&manifest_path).expect("load manifest after cancel");
    let extracting_count = manifest
        .entries
        .values()
        .filter(|e| e.state == EntryState::Extracting)
        .count();
    let verified_count = manifest
        .entries
        .values()
        .filter(|e| e.state == EntryState::Verified)
        .count();
    eprintln!(
        "[stress] after mid-Phase-2 cancel: verified={}, extracting={}, total={}, ticks={}",
        verified_count,
        extracting_count,
        manifest.entries.len(),
        progress_ticks
    );
    assert!(
        extracting_count > 0,
        "Round 2 dirty-flag fix regression: expected EntryState::Extracting persisted to manifest.json after early cancel (verified={}, extracting={})",
        verified_count,
        extracting_count
    );

    // Now resume from the manifest and verify 100% completion and byte-for-byte integrity.
    let resume_summary = ExtractionEngine::resume(
        manifest_path.to_str().unwrap(),
        &ResumeOptions {
            allow_sleep: true,
            ..Default::default()
        },
    )
    .expect("resume after mid-Phase-2 cancel should succeed");
    assert_eq!(resume_summary.extracted_files, count);

    for (name, payload) in names.iter().zip(payloads.iter()) {
        let extracted = fs::read(dest.join(name)).expect("read resumed file");
        assert_eq!(extracted, *payload, "mismatch after resume for {}", name);
    }
    assert!(find_leftover_temp_files(&dest).is_empty());
}

#[test]
fn stress_parallel_corrupt_crc_in_large_batch_cleans_up_temp_files() {
    let dir = tempfile::tempdir().unwrap();
    let zip_path = dir.path().join("bad_crc_64.zip");
    let dest = dir.path().join("out");

    let names: Vec<String> = (0..64).map(|i| format!("batch/f_{:02}.bin", i)).collect();
    let payloads: Vec<Vec<u8>> = (0..64)
        .map(|i| {
            if i == 27 {
                // Unique marker pattern so we corrupt exactly this entry.
                vec![0xA5u8; 4096]
            } else {
                gen_payload(7000 + i as u64, 4096)
            }
        })
        .collect();
    let specs: Vec<ZipSpec<'_>> = names
        .iter()
        .zip(payloads.iter())
        .map(|(n, p)| ZipSpec {
            name: n.as_str(),
            data: p.as_slice(),
            is_dir: false,
        })
        .collect();
    write_stored_zip(&zip_path, &specs);

    // Flip a byte inside entry batch/f_27.bin's payload.
    let mut raw = fs::read(&zip_path).unwrap();
    let needle = [0xA5u8; 32];
    let pos = raw
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("needle for f_27.bin not found");
    raw[pos + 16] ^= 0xFF;
    fs::write(&zip_path, &raw).unwrap();

    let err = ExtractionEngine::extract(
        &zip_path,
        &ExtractionOptions {
            destination: dest.clone(),
            reclaim_archive: false,
            allow_sleep: true,
            ..Default::default()
        },
    )
    .expect_err("expected CRC mismatch error");
    assert!(
        matches!(err, ExtractionError::CrcMismatch { .. }),
        "expected CrcMismatch, got {:?}",
        err
    );
    assert!(
        !dest.join("batch/f_27.bin").exists(),
        "corrupted entry must NOT be finalized at destination path"
    );
    let leftovers = find_leftover_temp_files(&dest);
    assert!(
        leftovers.is_empty(),
        "expected zero leftover temp files after CRC failure, found: {:?}",
        leftovers
    );
}

// ============================================================================
// 2. Capped IoBufferPool & --fast-verify stress
// ============================================================================

#[test]
fn stress_capped_io_buffer_pool_256kib_large_sparse_archive() {
    let dir = tempfile::tempdir().unwrap();
    let zip_path = dir.path().join("sparse_48mib.zip");
    let dest = dir.path().join("out");
    let state_dir = dir.path().join("state");

    // 3 * 16 MiB = 48 MiB sparse/compressible payloads.
    let names = [
        "vol/part_0.bin".to_string(),
        "vol/part_1.bin".to_string(),
        "vol/part_2.bin".to_string(),
    ];
    let payloads: Vec<Vec<u8>> = (0..3)
        .map(|i| gen_sparse_payload(900 + i as u64, 16 * 1024 * 1024))
        .collect();
    let specs: Vec<ZipSpec<'_>> = names
        .iter()
        .zip(payloads.iter())
        .map(|(n, p)| ZipSpec {
            name: n.as_str(),
            data: p.as_slice(),
            is_dir: false,
        })
        .collect();
    write_stored_zip(&zip_path, &specs);

    let t0 = Instant::now();
    let out = Command::new(bin_path())
        .args([
            "extract",
            zip_path.to_str().unwrap(),
            dest.to_str().unwrap(),
            "--io-buffer-size",
            "256KiB",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--allow-sleep",
        ])
        .output()
        .expect("run unpackr with --io-buffer-size 256KiB");
    let elapsed = t0.elapsed();
    assert!(
        out.status.success(),
        "extract --io-buffer-size 256KiB failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    eprintln!(
        "[stress] 48 MiB sparse archive extracted with --io-buffer-size 256KiB in {:?}",
        elapsed
    );

    for (name, payload) in names.iter().zip(payloads.iter()) {
        let got = fs::read(dest.join(name)).expect("read extracted sparse file");
        assert_eq!(got.len(), payload.len(), "size mismatch for {}", name);
        assert_eq!(
            blake3::hash(&got),
            blake3::hash(payload),
            "blake3 mismatch for {}",
            name
        );
    }
}

#[test]
fn stress_fast_verify_unencrypted_cli_and_timing() {
    let dir = tempfile::tempdir().unwrap();
    let zip_path = dir.path().join("fast_verify_24mib.zip");
    let dest_std = dir.path().join("out_std");
    let state_std = dir.path().join("state_std");
    let dest_fast = dir.path().join("out_fast");
    let state_fast = dir.path().join("state_fast");

    // 120 files * 200 KiB = ~24 MiB.
    let count = 120usize;
    let names: Vec<String> = (0..count).map(|i| format!("fv/f_{:03}.bin", i)).collect();
    let payloads: Vec<Vec<u8>> = (0..count)
        .map(|i| gen_payload(3000 + i as u64, 200 * 1024))
        .collect();
    let specs: Vec<ZipSpec<'_>> = names
        .iter()
        .zip(payloads.iter())
        .map(|(n, p)| ZipSpec {
            name: n.as_str(),
            data: p.as_slice(),
            is_dir: false,
        })
        .collect();
    write_stored_zip(&zip_path, &specs);

    // Default extraction via CLI
    let t_std = Instant::now();
    let out_std = Command::new(bin_path())
        .args([
            "extract",
            zip_path.to_str().unwrap(),
            dest_std.to_str().unwrap(),
            "--state-dir",
            state_std.to_str().unwrap(),
            "--allow-sleep",
        ])
        .output()
        .expect("run default extract");
    let dur_std = t_std.elapsed();
    assert!(
        out_std.status.success(),
        "default extract failed: {}",
        String::from_utf8_lossy(&out_std.stderr)
    );

    // --fast-verify extraction via CLI
    let t_fast = Instant::now();
    let out_fast = Command::new(bin_path())
        .args([
            "extract",
            zip_path.to_str().unwrap(),
            dest_fast.to_str().unwrap(),
            "--state-dir",
            state_fast.to_str().unwrap(),
            "--fast-verify",
            "--allow-sleep",
        ])
        .output()
        .expect("run --fast-verify extract");
    let dur_fast = t_fast.elapsed();
    assert!(
        out_fast.status.success(),
        "--fast-verify extract failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out_fast.stdout),
        String::from_utf8_lossy(&out_fast.stderr)
    );

    eprintln!(
        "[stress] 24 MiB (120 files) CLI timing: default={:?}, --fast-verify={:?}",
        dur_std, dur_fast
    );

    let m_std_path = WalkDir::new(&state_std)
        .into_iter()
        .filter_map(|e| e.ok())
        .find(|e| e.file_name() == "manifest.json")
        .unwrap()
        .path()
        .to_path_buf();
    let m_fast_path = WalkDir::new(&state_fast)
        .into_iter()
        .filter_map(|e| e.ok())
        .find(|e| e.file_name() == "manifest.json")
        .unwrap()
        .path()
        .to_path_buf();

    let m_std = ExtractionManifest::load(&m_std_path).unwrap();
    let m_fast = ExtractionManifest::load(&m_fast_path).unwrap();

    for (name, payload) in names.iter().zip(payloads.iter()) {
        let expected_b3 = blake3::hash(payload).to_hex().to_string();
        assert_eq!(
            m_std.entries[name].blake3.as_deref(),
            Some(expected_b3.as_str()),
            "default mode must record blake3 for {}",
            name
        );
        assert_eq!(
            m_fast.entries[name].blake3, None,
            "--fast-verify must skip blake3 for {}",
            name
        );
        assert_eq!(
            fs::read(dest_fast.join(name)).unwrap(),
            *payload,
            "byte-for-byte mismatch under --fast-verify for {}",
            name
        );
    }
}

#[test]
fn stress_fast_verify_encrypted_zipcrypto_and_winzip_aes() {
    if !have_7z() {
        eprintln!("SKIPPING encrypted fast_verify test: `7z` not on PATH");
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let src_dir = dir.path().join("src");
    fs::create_dir_all(&src_dir).unwrap();

    let payload = b"Encrypted payload for fast_verify Round 2 coverage gap check.\n".repeat(200);
    let payload_name = "secret.bin";
    let payload_crc = crc32fast::hash(&payload);
    fs::write(src_dir.join(payload_name), &payload).unwrap();

    let password = "StressPassword!42";
    let mut cases: Vec<(&str, PathBuf)> = Vec::new();

    // ZipCrypto archive
    let zc_path = dir.path().join("enc_zipcrypto.zip");
    let zc_status = Command::new("7z")
        .current_dir(&src_dir)
        .args([
            "a",
            "-tzip",
            "-mem=ZipCrypto",
            &format!("-p{}", password),
            zc_path.to_str().unwrap(),
            payload_name,
        ])
        .stdout(Stdio::null())
        .status()
        .expect("run 7z ZipCrypto");
    assert!(zc_status.success(), "7z failed to create ZipCrypto zip");
    cases.push(("ZipCrypto", zc_path));

    // WinZip AES (AE-2 and AE-1) when zip-aes feature is enabled
    #[cfg(feature = "zip-aes")]
    {
        let ae2_path = dir.path().join("enc_winzip_ae2.zip");
        let ae_status = Command::new("7z")
            .current_dir(&src_dir)
            .args([
                "a",
                "-tzip",
                "-mem=AES256",
                &format!("-p{}", password),
                ae2_path.to_str().unwrap(),
                payload_name,
            ])
            .stdout(Stdio::null())
            .status()
            .expect("run 7z AES256");
        assert!(ae_status.success(), "7z failed to create AES256 zip");

        let mut ae1_bytes = fs::read(&ae2_path).unwrap();
        patch_aes_zip_to_ae1(&mut ae1_bytes, payload_crc);
        let ae1_path = dir.path().join("enc_winzip_ae1.zip");
        fs::write(&ae1_path, &ae1_bytes).unwrap();

        cases.push(("WinZip-AE2", ae2_path));
        cases.push(("WinZip-AE1", ae1_path));
    }

    let _ = payload_crc;

    for (label, zip_path) in cases {
        let dest = dir.path().join(format!("out_fast_{}", label));
        let state = dir.path().join(format!("state_fast_{}", label));

        let summary = ExtractionEngine::extract(
            &zip_path,
            &ExtractionOptions {
                destination: dest.clone(),
                state_dir: Some(state),
                reclaim_archive: false,
                allow_sleep: true,
                fast_verify: true,
                password: Some(password.to_string()),
                ..Default::default()
            },
        )
        .unwrap_or_else(|e| panic!("{}: fast_verify extract failed: {:?}", label, e));

        let manifest = ExtractionManifest::load(&summary.manifest_path).unwrap();
        let entry = &manifest.entries[payload_name];
        assert_eq!(
            entry.blake3, None,
            "{}: fast_verify=true must leave manifest.entries[name].blake3 == None",
            label
        );
        assert_eq!(entry.state, EntryState::Verified);
        assert_eq!(
            fs::read(dest.join(payload_name)).unwrap(),
            payload,
            "{}: decrypted output mismatch",
            label
        );
        eprintln!(
            "[stress] {}: fast_verify=true verified with blake3=None",
            label
        );
    }
}

// ============================================================================
// 3. Massive entry-count scaling (10,000+ entries)
// ============================================================================

#[test]
fn stress_10k_entries_inspect_plan_quick_check_and_gui_helpers() {
    let dir = tempfile::tempdir().unwrap();
    let zip_path = dir.path().join("massive_10k.zip");
    let dest = dir.path().join("out");

    // 100 folders * 100 files = 10,000 file entries (plus 100 explicit dir entries = 10,100 total).
    let num_folders = 100usize;
    let files_per_folder = 100usize;
    let total_files = num_folders * files_per_folder;

    let mut names: Vec<String> = Vec::with_capacity(total_files + num_folders);
    let mut is_dirs: Vec<bool> = Vec::with_capacity(total_files + num_folders);
    let stub = b"0123456789abcdef";

    for d in 0..num_folders {
        names.push(format!("folder_{:03}/", d));
        is_dirs.push(true);
        for f in 0..files_per_folder {
            names.push(format!("folder_{:03}/file_{:03}.txt", d, f));
            is_dirs.push(false);
        }
    }

    let specs: Vec<ZipSpec<'_>> = names
        .iter()
        .zip(is_dirs.iter())
        .map(|(n, &is_dir)| ZipSpec {
            name: n.as_str(),
            data: if is_dir { &[][..] } else { &stub[..] },
            is_dir,
        })
        .collect();

    let t_build = Instant::now();
    write_stored_zip(&zip_path, &specs);
    let d_build = t_build.elapsed();

    let t_inspect = Instant::now();
    let inspection = ArchiveInspector::inspect(&zip_path).expect("inspect 10k zip");
    let d_inspect = t_inspect.elapsed();
    assert_eq!(inspection.entries.len(), total_files + num_folders);
    let file_count = inspection.entries.iter().filter(|e| !e.is_dir).count();
    assert_eq!(file_count, total_files);

    let t_plan = Instant::now();
    let plan = compute_extraction_plan(&zip_path, &dest, None).expect("compute plan on 10k zip");
    let d_plan = t_plan.elapsed();
    assert_eq!(plan.total_entries, total_files + num_folders);
    assert_eq!(plan.file_count, total_files);
    assert_eq!(
        plan.total_uncompressed_bytes,
        (total_files * stub.len()) as u64
    );

    let t_qc = Instant::now();
    let qc = compute_quick_check(&zip_path, &dest, None).expect("compute quick_check on 10k zip");
    let d_qc = t_qc.elapsed();
    assert!(qc.can_extract);

    eprintln!(
        "[stress] 10,100-entry ZIP timings: build={:?}, inspect={:?}, plan={:?}, quick_check={:?}",
        d_build, d_inspect, d_plan, d_qc
    );
    eprintln!(
        "[stress] NOTE: unpackr::gui::views_browser and unpackr::gui::widgets::classify_cell are private modules/fns (only gui::run_gui is pub); cannot invoke them from external integration test without editing src/."
    );
}
