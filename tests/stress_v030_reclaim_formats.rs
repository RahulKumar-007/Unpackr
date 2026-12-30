//! Comprehensive stress-test suite for Unpackr v0.3.0 Sections 1 & 2:
//! 1. ZIP `TailTruncate` (200+ mixed entries, >512 KiB, interrupt/resume after CD truncated)
//! 2. Encrypted ZIP (`ZipCrypto`, `WinZip AES` AE-1 & AE-2, multi-file, compressible + incompressible)
//! 3. `.tar`, `.tar.gz`, `.tar.bz2`, `.tar.xz`, `.tar.zst` (150+ entries, Unicode, sparse, traversal/symlink-escape)
//! 4. `.7z` (100+ entries: non-solid, solid, `-p`, `-mhe=on -p`)
//! 5. RAR5 mid-entry `--stream-reclaim` (`m0` and `m3`, multi-MiB mixed payloads)
//! 6. Selective extraction (`--include` / `--exclude`) with 100+ entries (`[brackets]`, spaces, Unicode)
//! 7. `--dry-run` (zero writes) & `--report` (JSON & text on `check`, `plan`, `verify`, no password leak)

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use serde_json::Value;
use tempfile::tempdir;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use unpackr::extraction::{CollisionPolicy, ExtractionEngine, ExtractionOptions, ResumeOptions};
use unpackr::reclamation::{get_physical_allocated_bytes, supports_sparse_files, ReclaimMode};
use unpackr::state::tracker::StateTracker;

fn unpackr_bin() -> &'static str {
    env!("CARGO_BIN_EXE_unpackr")
}

fn tool_available(name: &str) -> bool {
    Command::new("which")
        .arg(name)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn run_cli(args: &[&str]) -> Output {
    Command::new(unpackr_bin())
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("failed to run unpackr {:?}: {}", args, e))
}

fn run_cli_with_stdin(args: &[&str], stdin_data: &str) -> Output {
    let mut child = Command::new(unpackr_bin())
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("failed to spawn unpackr {:?}: {}", args, e));
    if let Some(stdin) = child.stdin.as_mut() {
        stdin
            .write_all(stdin_data.as_bytes())
            .expect("write stdin password");
    }
    child.wait_with_output().expect("wait for unpackr")
}

fn pseudo_random(len: usize, seed: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut x = seed.max(1);
    for _ in 0..len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out.push((x >> 24) as u8);
    }
    out
}

fn compressible_payload(len: usize, tag: &str) -> Vec<u8> {
    // Realistic varied compressible text (compresses well without triggering the 1500x zip-bomb guard).
    let mut out = Vec::with_capacity(len);
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15 ^ (tag.len() as u64);
    for b in tag.bytes() {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(b as u64);
    }
    let words = [
        "alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india",
        "juliet", "kilo", "lima", "mike", "november", "oscar", "papa", "archive", "stream",
        "reclaim", "verify", "chunk", "block", "offset", "sector",
    ];
    let mut line_no = 0u64;
    while out.len() < len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let w1 = words[(x as usize) % words.len()];
        let w2 = words[((x >> 8) as usize) % words.len()];
        let w3 = words[((x >> 16) as usize) % words.len()];
        let line = format!("{} {:06} {} {} {}\n", tag, line_no, w1, w2, w3);
        let bytes = line.as_bytes();
        let take = (len - out.len()).min(bytes.len());
        out.extend_from_slice(&bytes[..take]);
        line_no += 1;
    }
    out
}

fn sparse_payload(total_len: usize, seed: u64) -> Vec<u8> {
    let mut buf = vec![0u8; total_len];
    if total_len >= 64 {
        let head = pseudo_random(32, seed);
        let tail = pseudo_random(32, seed ^ 0xDEAD_BEEF_CAFE_BABE);
        buf[..32].copy_from_slice(&head);
        buf[total_len - 32..].copy_from_slice(&tail);
    }
    buf
}

fn assert_verify_json_passes(dest: &Path) -> Value {
    let out = run_cli(&["verify", dest.to_str().unwrap(), "--json"]);
    assert!(
        out.status.success(),
        "verify --json failed for {:?}:\nstdout: {}\nstderr: {}",
        dest,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let json: Value = serde_json::from_slice(&out.stdout).expect("valid verify JSON");
    assert_eq!(
        json["failures_count"], 0,
        "verify reported failures: {}",
        json
    );
    json
}

fn assert_no_payload_or_temp_files(dir: &Path) {
    if !dir.exists() {
        return;
    }
    for entry in walkdir::WalkDir::new(dir)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        let rel = entry.path().strip_prefix(dir).unwrap();
        if rel.starts_with(".unpackr") {
            continue;
        }
        if entry.file_type().is_file() || entry.file_type().is_symlink() {
            panic!(
                "Unexpected extracted or temp file left behind: {:?}",
                entry.path()
            );
        }
    }
}

fn assert_secret_absent(dir: &Path, secret: &str) {
    let manifest_path = dir.join(".unpackr/manifest.json");
    if manifest_path.exists() {
        let content = fs::read_to_string(&manifest_path).unwrap();
        assert!(
            !content.contains(secret),
            "Secret leaked in manifest.json at {:?}",
            manifest_path
        );
    }
}

fn assert_output_no_secret(out: &Output, secret: &str, context: &str) {
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stdout.contains(secret),
        "Secret leaked in stdout during {}",
        context
    );
    assert!(
        !stderr.contains(secret),
        "Secret leaked in stderr during {}",
        context
    );
}

fn write_source_tree(root: &Path, entries: &BTreeMap<String, Vec<u8>>) {
    for (rel, data) in entries {
        let full = root.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create source parent dir");
        }
        fs::write(&full, data).expect("write source file");
    }
}

fn verify_tree_exact(dest: &Path, expected: &BTreeMap<String, Vec<u8>>) {
    for (rel, expected_bytes) in expected {
        let p = dest.join(rel);
        assert!(p.exists(), "Missing extracted file: {:?}", p);
        let actual = fs::read(&p).unwrap_or_else(|e| panic!("failed reading {:?}: {}", p, e));
        assert_eq!(
            actual.len(),
            expected_bytes.len(),
            "Length mismatch on {}: got {} expected {}",
            rel,
            actual.len(),
            expected_bytes.len()
        );
        assert_eq!(actual, *expected_bytes, "Byte mismatch on {}", rel);
    }
}

/// Builds a 220-file mixed ZIP (nested dirs, empty, tiny, sparse, compressible, incompressible,
/// and multiple >512 KiB entries).
fn build_stress_zip(zip_path: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut entries = BTreeMap::new();
    let file = File::create(zip_path).expect("create stress zip");
    let mut writer = ZipWriter::new(file);
    let stored = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    let deflated = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

    // Explicit nested empty dirs
    for d in ["empty_dir_a/", "deep/nested/empty_dir_b/"] {
        writer.add_directory(d, stored).expect("add dir");
    }

    // 4 large entries (>512 KiB each: stored & deflated, compressible & incompressible)
    let large_specs: Vec<(&str, Vec<u8>, CompressionMethod)> = vec![
        (
            "large/incomp_stored_600k.bin",
            pseudo_random(600 * 1024, 0xA111_2222_3333_4444),
            CompressionMethod::Stored,
        ),
        (
            "large/incomp_deflate_640k.bin",
            pseudo_random(640 * 1024, 0xB222_3333_4444_5555),
            CompressionMethod::Deflated,
        ),
        (
            "large/comp_deflate_700k.txt",
            compressible_payload(700 * 1024, "large-comp"),
            CompressionMethod::Deflated,
        ),
        (
            "large/sparse_600k.bin",
            sparse_payload(600 * 1024, 0xC333_4444_5555_6666),
            CompressionMethod::Deflated,
        ),
    ];
    for (name, data, method) in large_specs {
        let opts = if method == CompressionMethod::Stored {
            stored
        } else {
            deflated
        };
        writer.start_file(name, opts).expect("start large entry");
        writer.write_all(&data).expect("write large entry");
        entries.insert(name.to_string(), data);
    }

    // 216 mixed entries across nested directories
    for i in 0..216usize {
        let depth_dir = match i % 5 {
            0 => "flat",
            1 => "a/b",
            2 => "a/b/c/d",
            3 => "mix/sub_1/sub_2",
            _ => "tiny/bucket",
        };
        let name = format!("{}/item_{:03}.dat", depth_dir, i);
        let data = match i % 6 {
            0 => Vec::new(),               // empty
            1 => vec![b'x'; 1 + (i % 13)], // tiny
            2 => sparse_payload(64 * 1024 + (i % 4) * 4096, 0x1000 + i as u64),
            3 => compressible_payload(12 * 1024 + (i % 8) * 1024, &format!("c{}", i)),
            4 => pseudo_random(8 * 1024 + (i % 7) * 1024, 0x2000 + i as u64),
            _ => format!("short-text-entry-{}\n", i).into_bytes(),
        };
        let opts = if i % 2 == 0 { stored } else { deflated };
        writer.start_file(&name, opts).expect("start zip entry");
        writer.write_all(&data).expect("write zip entry");
        entries.insert(name, data);
    }

    writer.finish().expect("finish stress zip");
    entries
}

/// Patches a multi-entry WinZip AES ZIP (produced by `7z -mem=AES256`) from AE-2 to AE-1
/// in both Local File Headers and Central Directory Headers, populating each entry's real CRC-32.
fn patch_multi_aes_zip_to_ae1(bytes: &mut [u8], crc_by_name: &BTreeMap<String, u32>) {
    fn patch_extra_ae_version(extra: &mut [u8]) -> usize {
        let mut i = 0usize;
        let mut count = 0usize;
        while i + 4 <= extra.len() {
            let hdr_id = u16::from_le_bytes([extra[i], extra[i + 1]]);
            let data_size = u16::from_le_bytes([extra[i + 2], extra[i + 3]]) as usize;
            let end = i + 4 + data_size;
            if end > extra.len() {
                break;
            }
            if hdr_id == 0x9901 && data_size >= 7 && &extra[i + 6..i + 8] == b"AE" {
                let ver = u16::from_le_bytes([extra[i + 4], extra[i + 5]]);
                if ver == 2 {
                    extra[i + 4] = 1;
                    extra[i + 5] = 0;
                    count += 1;
                }
            }
            i = end;
        }
        count
    }

    let mut lfh_patched = 0usize;
    let mut cd_patched = 0usize;
    let mut pos = 0usize;
    while pos + 30 <= bytes.len() {
        if &bytes[pos..pos + 4] == b"PK\x03\x04" {
            let name_len = u16::from_le_bytes([bytes[pos + 26], bytes[pos + 27]]) as usize;
            let extra_len = u16::from_le_bytes([bytes[pos + 28], bytes[pos + 29]]) as usize;
            let comp_size = u32::from_le_bytes([
                bytes[pos + 18],
                bytes[pos + 19],
                bytes[pos + 20],
                bytes[pos + 21],
            ]) as usize;
            let name_start = pos + 30;
            let name_end = name_start + name_len;
            let extra_end = name_end + extra_len;
            if extra_end <= bytes.len() {
                let name = String::from_utf8_lossy(&bytes[name_start..name_end]).to_string();
                let norm = name.replace('\\', "/");
                if let Some(&crc) = crc_by_name.get(&norm) {
                    bytes[pos + 14..pos + 18].copy_from_slice(&crc.to_le_bytes());
                    lfh_patched += patch_extra_ae_version(&mut bytes[name_end..extra_end]);
                }
                pos = extra_end + comp_size;
                continue;
            }
        } else if &bytes[pos..pos + 4] == b"PK\x01\x02" && pos + 46 <= bytes.len() {
            let name_len = u16::from_le_bytes([bytes[pos + 28], bytes[pos + 29]]) as usize;
            let extra_len = u16::from_le_bytes([bytes[pos + 30], bytes[pos + 31]]) as usize;
            let comment_len = u16::from_le_bytes([bytes[pos + 32], bytes[pos + 33]]) as usize;
            let name_start = pos + 46;
            let name_end = name_start + name_len;
            let extra_end = name_end + extra_len;
            let next = extra_end + comment_len;
            if next <= bytes.len() {
                let name = String::from_utf8_lossy(&bytes[name_start..name_end]).to_string();
                let norm = name.replace('\\', "/");
                if let Some(&crc) = crc_by_name.get(&norm) {
                    bytes[pos + 16..pos + 20].copy_from_slice(&crc.to_le_bytes());
                    cd_patched += patch_extra_ae_version(&mut bytes[name_end..extra_end]);
                }
                pos = next;
                continue;
            }
        } else if &bytes[pos..pos + 4] == b"PK\x05\x06" {
            break;
        }
        pos += 1;
    }

    assert_eq!(
        lfh_patched,
        crc_by_name.len(),
        "Expected {} LFH AE-2->AE-1 patches, got {}",
        crc_by_name.len(),
        lfh_patched
    );
    assert_eq!(
        cd_patched,
        crc_by_name.len(),
        "Expected {} CD AE-2->AE-1 patches, got {}",
        crc_by_name.len(),
        cd_patched
    );
}

/// Writes a minimal POSIX ustar header + data into `buf`.
fn append_tar_entry(buf: &mut Vec<u8>, name: &str, typeflag: u8, linkname: &str, data: &[u8]) {
    let mut header = [0u8; 512];
    let name_bytes = name.as_bytes();
    assert!(name_bytes.len() <= 100, "tar name too long: {}", name);
    header[..name_bytes.len()].copy_from_slice(name_bytes);
    header[100..108].copy_from_slice(b"0000755\0");
    header[108..116].copy_from_slice(b"0000000\0");
    header[116..124].copy_from_slice(b"0000000\0");
    let size_str = format!("{:011o}\0", data.len());
    header[124..136].copy_from_slice(size_str.as_bytes());
    header[136..148].copy_from_slice(b"00000000000\0");
    header[148..156].copy_from_slice(b"        ");
    header[156] = typeflag;
    let link_bytes = linkname.as_bytes();
    assert!(link_bytes.len() <= 100, "linkname too long: {}", linkname);
    header[157..157 + link_bytes.len()].copy_from_slice(link_bytes);
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");

    let chksum: u32 = header.iter().map(|&b| b as u32).sum();
    let chk_str = format!("{:06o}\0 ", chksum);
    header[148..156].copy_from_slice(chk_str.as_bytes());

    buf.extend_from_slice(&header);
    buf.extend_from_slice(data);
    let rem = data.len() % 512;
    if rem != 0 {
        buf.resize(buf.len() + (512 - rem), 0);
    }
}

fn finish_tar(buf: &mut Vec<u8>) {
    buf.resize(buf.len() + 1024, 0);
}

// ===========================================================================
// 1. ZIP TailTruncate stress (220 entries + >512 KiB + interrupt/resume)
// ===========================================================================

#[test]
fn stress_zip_tail_truncate_220_entries_and_verify() {
    let work = tempdir().unwrap();
    let zip_path = work.path().join("stress_220.zip");
    let entries = build_stress_zip(&zip_path);
    assert_eq!(entries.len(), 220);

    let orig_len = fs::metadata(&zip_path).unwrap().len();
    assert!(
        orig_len > 2_000_000,
        "expected >2 MiB zip, got {}",
        orig_len
    );

    let dest = work.path().join("out");
    let out = run_cli(&[
        "extract",
        zip_path.to_str().unwrap(),
        dest.to_str().unwrap(),
        "--reclaim-archive",
        "--reclaim-mode",
        "tail-truncate",
        "--yes",
    ]);
    assert!(
        out.status.success(),
        "tail-truncate extract failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let final_len = fs::metadata(&zip_path).unwrap().len();
    let final_phys = get_physical_allocated_bytes(&zip_path).unwrap_or(final_len);
    assert_eq!(
        final_len, 0,
        "logical size should be 0 B, got {}",
        final_len
    );
    assert_eq!(
        final_phys, 0,
        "physical allocated size should be 0 B, got {}",
        final_phys
    );

    verify_tree_exact(&dest, &entries);

    let manifest_json: Value =
        serde_json::from_str(&fs::read_to_string(dest.join(".unpackr/manifest.json")).unwrap())
            .unwrap();
    assert_eq!(manifest_json["reclaim_mode"], "tail-truncate");
    assert_eq!(manifest_json["tail_truncated_offset"], 0);

    let vj = assert_verify_json_passes(&dest);
    assert_eq!(vj["format"], "zip");
}

#[test]
fn stress_zip_tail_truncate_interrupt_and_resume_after_cd_gone() {
    let work = tempdir().unwrap();
    let zip_path = work.path().join("stress_resume.zip");
    let entries = build_stress_zip(&zip_path);
    let orig_len = fs::metadata(&zip_path).unwrap().len();

    let dest = work.path().join("out_resume");
    let opts = ExtractionOptions {
        destination: dest.clone(),
        collision_policy: CollisionPolicy::Fail,
        reclaim_archive: true,
        reclaim_mode: ReclaimMode::TailTruncate,
        quiet: true,
        allow_sleep: true,
        ..Default::default()
    };

    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_cb = Arc::clone(&cancel);
    let mut reclaimed_seen = false;
    let res = ExtractionEngine::extract_with_progress_and_cancel(
        &zip_path,
        &opts,
        |p| {
            // Let several entries complete and truncate before interrupting.
            if p.reclaimed_archive_bytes >= 256 * 1024 {
                reclaimed_seen = true;
                cancel_cb.store(true, Ordering::Relaxed);
            }
        },
        Some(cancel),
    );
    assert!(reclaimed_seen, "expected >=256 KiB reclaimed before cancel");
    assert!(res.is_err(), "expected cancellation error");

    let mid_len = fs::metadata(&zip_path).unwrap().len();
    assert!(
        mid_len > 0 && mid_len < orig_len,
        "expected partial truncation (0 < {} < {})",
        mid_len,
        orig_len
    );

    let tracker_pre = StateTracker::load_from_file(&dest.join(".unpackr/manifest.json")).unwrap();
    assert_eq!(
        tracker_pre.manifest.reclaim_mode,
        Some(ReclaimMode::TailTruncate)
    );
    assert!(tracker_pre.manifest.tail_truncated_offset.is_some());
    assert!(tracker_pre.manifest.pending_count() >= 1);

    // Confirm CD is genuinely gone before resuming.
    assert!(
        unpackr::archive::ArchiveInspector::inspect(&zip_path).is_err(),
        "expected Central Directory to be truncated"
    );

    ExtractionEngine::resume(
        dest.to_str().unwrap(),
        &ResumeOptions {
            reclaim_archive: true,
            reclaim_mode: ReclaimMode::TailTruncate,
            quiet: true,
            allow_sleep: true,
            ..Default::default()
        },
    )
    .expect("resume tail-truncated 220-entry ZIP");

    let final_len = fs::metadata(&zip_path).unwrap().len();
    let final_phys = get_physical_allocated_bytes(&zip_path).unwrap_or(final_len);
    assert_eq!(final_len, 0, "expected 0 B logical size after resume");
    assert_eq!(final_phys, 0, "expected 0 B physical size after resume");

    verify_tree_exact(&dest, &entries);
    assert_verify_json_passes(&dest);
}

// ===========================================================================
// 2. Encrypted ZIP (ZipCrypto, WinZip AES AE-1 & AE-2) multi-file stress
// ===========================================================================

#[test]
fn stress_encrypted_zip_zipcrypto_and_aes_ae1_ae2() {
    if !tool_available("7z") {
        eprintln!("SKIPPING stress_encrypted_zip: `7z` not on PATH");
        return;
    }

    let password = "SuperSecret-ZIP-Pass!42";
    let wrong_password = "Wrong-ZIP-Pass!99";

    let work = tempdir().unwrap();
    let src_dir = work.path().join("src");
    let mut entries = BTreeMap::new();
    entries.insert(
        "docs/notes.txt".to_string(),
        compressible_payload(256 * 1024, "zip-enc-doc"),
    );
    entries.insert(
        "bin/random_512k.bin".to_string(),
        pseudo_random(512 * 1024, 0xFACE_B00C_1234_5678),
    );
    entries.insert(
        "nested/deep/mixed.bin".to_string(),
        compressible_payload(128 * 1024, "mixed-a")
            .into_iter()
            .chain(pseudo_random(128 * 1024, 0x9876_5432_10FE_DCBA))
            .collect(),
    );
    entries.insert("empty.txt".to_string(), Vec::new());
    write_source_tree(&src_dir, &entries);

    let crc_by_name: BTreeMap<String, u32> = entries
        .iter()
        .map(|(k, v)| (k.clone(), crc32fast::hash(v)))
        .collect();

    // Build ZipCrypto multi-file archive
    let zipcrypto_path = work.path().join("multi_zipcrypto.zip");
    let st = Command::new("7z")
        .current_dir(&src_dir)
        .args([
            "a",
            "-tzip",
            "-r",
            &format!("-p{}", password),
            "-mem=ZipCrypto",
            zipcrypto_path.to_str().unwrap(),
            ".",
        ])
        .stdout(Stdio::null())
        .status()
        .expect("run 7z ZipCrypto");
    assert!(st.success(), "7z failed creating ZipCrypto archive");

    // Build WinZip AES AE-2 multi-file archive
    let aes2_path = work.path().join("multi_aes2.zip");
    let st = Command::new("7z")
        .current_dir(&src_dir)
        .args([
            "a",
            "-tzip",
            "-r",
            &format!("-p{}", password),
            "-mem=AES256",
            aes2_path.to_str().unwrap(),
            ".",
        ])
        .stdout(Stdio::null())
        .status()
        .expect("run 7z AES256");
    assert!(st.success(), "7z failed creating AES256 archive");

    // Patch AE-2 -> AE-1 across every entry
    let mut ae1_bytes = fs::read(&aes2_path).unwrap();
    patch_multi_aes_zip_to_ae1(&mut ae1_bytes, &crc_by_name);
    let ae1_path = work.path().join("multi_aes1.zip");
    fs::write(&ae1_path, &ae1_bytes).unwrap();

    let cases: Vec<(&str, PathBuf)> = vec![
        ("ZipCrypto", zipcrypto_path),
        ("WinZip-AE2", aes2_path),
        ("WinZip-AE1", ae1_path),
    ];

    for (label, arc_path) in &cases {
        let orig_bytes = fs::read(arc_path).unwrap();

        // Wrong password: clean error, no echo, no temp/payload files, archive untouched
        let wrong_dest = work.path().join(format!("{}_wrong", label));
        let wrong_out = run_cli_with_stdin(
            &[
                "extract",
                arc_path.to_str().unwrap(),
                wrong_dest.to_str().unwrap(),
                "--password-stdin",
            ],
            &format!("{}\n", wrong_password),
        );
        assert!(
            !wrong_out.status.success(),
            "{}: expected wrong password to fail",
            label
        );
        assert_output_no_secret(&wrong_out, wrong_password, &format!("{}-wrong-pw", label));
        assert_output_no_secret(&wrong_out, password, &format!("{}-wrong-pw", label));
        assert_no_payload_or_temp_files(&wrong_dest);
        assert_secret_absent(&wrong_dest, wrong_password);
        assert_eq!(
            fs::read(arc_path).unwrap(),
            orig_bytes,
            "{}: archive modified on wrong pw",
            label
        );

        // --reclaim-archive must be refused even with valid password
        let reclaim_dest = work.path().join(format!("{}_reclaim", label));
        let reclaim_out = run_cli_with_stdin(
            &[
                "extract",
                arc_path.to_str().unwrap(),
                reclaim_dest.to_str().unwrap(),
                "--password-stdin",
                "--reclaim-archive",
                "--yes",
            ],
            &format!("{}\n", password),
        );
        assert!(
            !reclaim_out.status.success(),
            "{}: expected --reclaim-archive to be refused on encrypted ZIP",
            label
        );
        assert_output_no_secret(
            &reclaim_out,
            password,
            &format!("{}-reclaim-refused", label),
        );
        assert_eq!(
            fs::read(arc_path).unwrap(),
            orig_bytes,
            "{}: archive modified when reclaim refused",
            label
        );

        // Valid extraction via --password-stdin
        let ok_dest = work.path().join(format!("{}_ok", label));
        let ok_out = run_cli_with_stdin(
            &[
                "extract",
                arc_path.to_str().unwrap(),
                ok_dest.to_str().unwrap(),
                "--password-stdin",
                "--json",
            ],
            &format!("{}\n", password),
        );
        assert!(
            ok_out.status.success(),
            "{}: valid encrypted ZIP extraction failed:\nstdout: {}\nstderr: {}",
            label,
            String::from_utf8_lossy(&ok_out.stdout),
            String::from_utf8_lossy(&ok_out.stderr)
        );
        assert_output_no_secret(&ok_out, password, &format!("{}-ok", label));
        assert_secret_absent(&ok_dest, password);
        verify_tree_exact(&ok_dest, &entries);
        assert_verify_json_passes(&ok_dest);
    }
}

// ===========================================================================
// 3. TAR variants (.tar, .tar.gz, .tar.bz2, .tar.xz, .tar.zst) stress
// ===========================================================================

#[test]
fn stress_tar_all_variants_160_entries_and_security() {
    if !tool_available("tar") {
        eprintln!("SKIPPING stress_tar: `tar` not on PATH");
        return;
    }

    let work = tempdir().unwrap();
    let src_dir = work.path().join("tar_src");
    let mut entries = BTreeMap::new();

    // 160 entries: deep dirs, Unicode names, sparse zero-runs, large compressible & incompressible
    entries.insert(
        "large/incomp_512k.bin".to_string(),
        pseudo_random(512 * 1024, 0x3141_5926_5358_9793),
    );
    entries.insert(
        "large/comp_512k.txt".to_string(),
        compressible_payload(512 * 1024, "tar-comp"),
    );
    entries.insert(
        "large/sparse_256k.bin".to_string(),
        sparse_payload(256 * 1024, 0x2718_2818_2845_9045),
    );
    for (idx, name) in [
        "unicode/données_café.txt",
        "unicode/日本語/ファイル.txt",
        "unicode/ελληνικά/κείμενο.txt",
        "spaces/hello world file.txt",
    ]
    .iter()
    .enumerate()
    {
        entries.insert(
            name.to_string(),
            format!("Unicode tar payload #{}: {}\n", idx, name).into_bytes(),
        );
    }
    for i in 0..153usize {
        let rel = match i % 4 {
            0 => format!("deep/a/b/c/d/file_{:03}.bin", i),
            1 => format!("sparse/zero_{:03}.bin", i),
            2 => format!("text/log_{:03}.txt", i),
            _ => format!("misc/item_{:03}.dat", i),
        };
        let data = match i % 4 {
            0 => pseudo_random(4 * 1024 + (i % 5) * 512, 0x5000 + i as u64),
            1 => sparse_payload(16 * 1024, 0x6000 + i as u64),
            2 => compressible_payload(6 * 1024, &format!("t{}", i)),
            _ if i % 8 == 3 => Vec::new(),
            _ => format!("small-{}\n", i).into_bytes(),
        };
        entries.insert(rel, data);
    }
    assert_eq!(entries.len(), 160);
    write_source_tree(&src_dir, &entries);

    let base_tar = work.path().join("stress.tar");
    let mut top_level: Vec<String> = fs::read_dir(&src_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    top_level.sort();
    let mut tar_cmd = Command::new("tar");
    tar_cmd
        .current_dir(&src_dir)
        .args(["-cf", base_tar.to_str().unwrap()]);
    for name in &top_level {
        tar_cmd.arg(name);
    }
    let st = tar_cmd.status().expect("create base tar");
    assert!(st.success(), "tar failed to create base archive");

    let mut variants: Vec<(&str, PathBuf)> = vec![("tar", base_tar.clone())];
    for (ext, tool, args) in [
        ("tar.gz", "gzip", vec!["-c"]),
        ("tar.bz2", "bzip2", vec!["-c"]),
        ("tar.xz", "xz", vec!["-c"]),
        ("tar.zst", "zstd", vec!["-c", "-q"]),
    ] {
        if !tool_available(tool) {
            eprintln!("SKIPPING {} variant: `{}` not on PATH", ext, tool);
            continue;
        }
        let out_path = work.path().join(format!("stress.{}", ext));
        let input = File::open(&base_tar).unwrap();
        let output = File::create(&out_path).unwrap();
        let st = Command::new(tool)
            .args(&args)
            .stdin(Stdio::from(input))
            .stdout(Stdio::from(output))
            .status()
            .unwrap_or_else(|e| panic!("failed running {}: {}", tool, e));
        assert!(st.success(), "{} failed compressing {}", tool, ext);
        variants.push((ext, out_path));
    }

    for (label, arc_path) in &variants {
        let orig_len = fs::metadata(arc_path).unwrap().len();

        // --reclaim-archive must be rejected
        let rec_dest = work.path().join(format!("{}_reclaim", label));
        let rec_out = run_cli(&[
            "extract",
            arc_path.to_str().unwrap(),
            rec_dest.to_str().unwrap(),
            "--reclaim-archive",
            "--yes",
        ]);
        assert!(
            !rec_out.status.success(),
            "{}: expected --reclaim-archive to be rejected",
            label
        );
        assert_eq!(
            fs::metadata(arc_path).unwrap().len(),
            orig_len,
            "{}: archive modified when reclaim rejected",
            label
        );

        // Full extraction + byte verification + verify --json
        let dest = work.path().join(format!("{}_out", label));
        let out = run_cli(&[
            "extract",
            arc_path.to_str().unwrap(),
            dest.to_str().unwrap(),
        ]);
        assert!(
            out.status.success(),
            "{}: extract failed:\nstdout: {}\nstderr: {}",
            label,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        verify_tree_exact(&dest, &entries);
        assert_verify_json_passes(&dest);
    }

    // Hostile traversal archive (`../escape.txt`)
    let traversal_tar = work.path().join("hostile_traversal.tar");
    let mut tbuf = Vec::new();
    append_tar_entry(&mut tbuf, "../escape_me.txt", b'0', "", b"pwned");
    finish_tar(&mut tbuf);
    fs::write(&traversal_tar, &tbuf).unwrap();

    let trav_dest = work.path().join("trav_out");
    let trav_out = run_cli(&[
        "extract",
        traversal_tar.to_str().unwrap(),
        trav_dest.to_str().unwrap(),
    ]);
    assert!(
        !trav_out.status.success(),
        "Hostile traversal TAR must fail closed"
    );
    assert!(
        !work.path().join("escape_me.txt").exists(),
        "Traversal escaped destination directory!"
    );

    // Hostile symlink-escape archive (`link -> ../escape_dir` + `link/pwn.txt`)
    let escape_dir = work.path().join("escape_dir");
    fs::create_dir_all(&escape_dir).unwrap();
    let symlink_tar = work.path().join("hostile_symlink.tar");
    let mut sbuf = Vec::new();
    append_tar_entry(&mut sbuf, "link", b'2', "../escape_dir", b"");
    append_tar_entry(&mut sbuf, "link/pwn.txt", b'0', "", b"symlink-escape");
    finish_tar(&mut sbuf);
    fs::write(&symlink_tar, &sbuf).unwrap();

    let sym_dest = work.path().join("sym_out");
    let sym_out = run_cli(&[
        "extract",
        symlink_tar.to_str().unwrap(),
        sym_dest.to_str().unwrap(),
    ]);
    assert!(
        !sym_out.status.success(),
        "Hostile symlink-escape TAR must fail closed"
    );
    assert!(
        !escape_dir.join("pwn.txt").exists(),
        "Symlink escape wrote outside destination!"
    );
}

#[test]
fn regression_tar_dot_root_entry_extract_and_verify() {
    if !tool_available("tar") {
        eprintln!("SKIPPING regression_tar_dot_root_entry: `tar` not on PATH");
        return;
    }

    let work = tempdir().unwrap();
    let src_dir = work.path().join("dot_src");
    let mut entries = BTreeMap::new();
    entries.insert("root_file.txt".to_string(), b"hello from root\n".to_vec());
    entries.insert(
        "nested/sub/data.bin".to_string(),
        pseudo_random(8 * 1024, 0xD07D_07D0_7D07_D07D),
    );
    write_source_tree(&src_dir, &entries);

    let dot_tar = work.path().join("dot.tar");
    let st = Command::new("tar")
        .current_dir(&src_dir)
        .args(["-cf", dot_tar.to_str().unwrap(), "."])
        .status()
        .expect("create dot.tar");
    assert!(st.success(), "tar -cf dot.tar . failed");

    let dest = work.path().join("dot_out");
    let out = run_cli(&["extract", dot_tar.to_str().unwrap(), dest.to_str().unwrap()]);
    assert!(
        out.status.success(),
        "extract dot.tar failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    verify_tree_exact(&dest, &entries);
    assert_verify_json_passes(&dest);
}

// ===========================================================================
// 4. 7z stress (100+ entries: non-solid, solid, -p, -mhe=on -p)
// ===========================================================================

#[test]
fn stress_sevenz_110_entries_variants_and_reclaim_reject() {
    if !tool_available("7z") {
        eprintln!("SKIPPING stress_sevenz: `7z` not on PATH");
        return;
    }

    let password = "SevenZ-Stress-Pass#77";
    let wrong_password = "SevenZ-Wrong-Pass#00";

    let work = tempdir().unwrap();
    let src_dir = work.path().join("7z_src");
    let mut entries = BTreeMap::new();
    entries.insert(
        "large/incomp_384k.bin".to_string(),
        pseudo_random(384 * 1024, 0x7A7A_1111_2222_3333),
    );
    entries.insert(
        "large/comp_384k.txt".to_string(),
        compressible_payload(384 * 1024, "7z-comp"),
    );
    for i in 0..108usize {
        let rel = match i % 3 {
            0 => format!("docs/sub_{}/doc_{:03}.txt", i % 5, i),
            1 => format!("data/bin_{:03}.dat", i),
            _ => format!("sparse/s_{:03}.bin", i),
        };
        let data = match i % 3 {
            0 => compressible_payload(4 * 1024, &format!("sz{}", i)),
            1 => pseudo_random(3 * 1024, 0x7000 + i as u64),
            _ if i % 9 == 2 => Vec::new(),
            _ => sparse_payload(12 * 1024, 0x8000 + i as u64),
        };
        entries.insert(rel, data);
    }
    assert_eq!(entries.len(), 110);
    write_source_tree(&src_dir, &entries);

    let specs: Vec<(&str, Vec<String>, bool)> = vec![
        ("nonsolid", vec!["-ms=off".to_string()], false),
        ("solid", vec!["-ms=on".to_string()], false),
        (
            "encrypted",
            vec!["-ms=off".to_string(), format!("-p{}", password)],
            true,
        ),
        (
            "encrypted_mhe",
            vec![
                "-ms=on".to_string(),
                "-mhe=on".to_string(),
                format!("-p{}", password),
            ],
            true,
        ),
    ];

    for (label, extra_flags, is_encrypted) in specs {
        let arc_path = work.path().join(format!("stress_{}.7z", label));
        let mut cmd = Command::new("7z");
        cmd.current_dir(&src_dir).args(["a", "-t7z", "-r"]);
        for f in &extra_flags {
            cmd.arg(f);
        }
        cmd.arg(arc_path.to_str().unwrap()).arg(".");
        let st = cmd.stdout(Stdio::null()).status().expect("run 7z");
        assert!(st.success(), "7z failed creating {}", label);
        let orig_bytes = fs::read(&arc_path).unwrap();

        // --reclaim-archive must be rejected
        let rec_dest = work.path().join(format!("7z_{}_reclaim", label));
        let rec_out = if is_encrypted {
            run_cli_with_stdin(
                &[
                    "extract",
                    arc_path.to_str().unwrap(),
                    rec_dest.to_str().unwrap(),
                    "--password-stdin",
                    "--reclaim-archive",
                    "--yes",
                ],
                &format!("{}\n", password),
            )
        } else {
            run_cli(&[
                "extract",
                arc_path.to_str().unwrap(),
                rec_dest.to_str().unwrap(),
                "--reclaim-archive",
                "--yes",
            ])
        };
        assert!(
            !rec_out.status.success(),
            "7z {}: expected --reclaim-archive to be rejected",
            label
        );
        assert_eq!(fs::read(&arc_path).unwrap(), orig_bytes);

        if is_encrypted {
            let wrong_dest = work.path().join(format!("7z_{}_wrong", label));
            let wrong_out = run_cli_with_stdin(
                &[
                    "extract",
                    arc_path.to_str().unwrap(),
                    wrong_dest.to_str().unwrap(),
                    "--password-stdin",
                ],
                &format!("{}\n", wrong_password),
            );
            assert!(
                !wrong_out.status.success(),
                "7z {}: wrong password must fail",
                label
            );
            assert_output_no_secret(&wrong_out, wrong_password, &format!("7z-{}-wrong", label));
            assert_no_payload_or_temp_files(&wrong_dest);
            assert_secret_absent(&wrong_dest, wrong_password);
        }

        // Valid extraction + byte verification + verify --json
        let ok_dest = work.path().join(format!("7z_{}_ok", label));
        let ok_out = if is_encrypted {
            run_cli_with_stdin(
                &[
                    "extract",
                    arc_path.to_str().unwrap(),
                    ok_dest.to_str().unwrap(),
                    "--password-stdin",
                    "--json",
                ],
                &format!("{}\n", password),
            )
        } else {
            run_cli(&[
                "extract",
                arc_path.to_str().unwrap(),
                ok_dest.to_str().unwrap(),
                "--json",
            ])
        };
        assert!(
            ok_out.status.success(),
            "7z {}: extract failed:\nstdout: {}\nstderr: {}",
            label,
            String::from_utf8_lossy(&ok_out.stdout),
            String::from_utf8_lossy(&ok_out.stderr)
        );
        if is_encrypted {
            assert_output_no_secret(&ok_out, password, &format!("7z-{}-ok", label));
            assert_secret_absent(&ok_dest, password);
        }
        verify_tree_exact(&ok_dest, &entries);
        assert_verify_json_passes(&ok_dest);
    }
}

// ===========================================================================
// 5. RAR5 mid-entry --stream-reclaim stress (m0 and m3, multi-MiB mixed)
// ===========================================================================

#[test]
fn stress_rar5_stream_reclaim_m0_and_m3() {
    if !tool_available("rar") {
        eprintln!("SKIPPING stress_rar5_stream_reclaim: `rar` not on PATH");
        return;
    }

    let work = tempdir().unwrap();
    if supports_sparse_files(work.path()) == Some(false) {
        eprintln!(
            "SKIPPING stress_rar5_stream_reclaim: filesystem lacks sparse/hole-punch support"
        );
        return;
    }

    let src_dir = work.path().join("rar_src");
    let mut entries = BTreeMap::new();
    // Multi-MiB incompressible + compressible payloads
    entries.insert(
        "big_incomp_4m.bin".to_string(),
        pseudo_random(4 * 1024 * 1024, 0xAAAA_BBBB_CCCC_DDDD),
    );
    let mut mixed_6m = compressible_payload(3 * 1024 * 1024, "rar-mixed");
    mixed_6m.extend_from_slice(&pseudo_random(3 * 1024 * 1024, 0x1234_5678_9ABC_DEF0));
    entries.insert("big_mixed_6m.bin".to_string(), mixed_6m);
    entries.insert(
        "small_check.txt".to_string(),
        b"small integrity check file\n".repeat(128),
    );
    write_source_tree(&src_dir, &entries);

    for mode_flag in ["-m0", "-m3"] {
        let label = mode_flag.trim_start_matches('-');
        let rar_path = work.path().join(format!("stress_{}.rar", label));
        let st = Command::new("rar")
            .current_dir(&src_dir)
            .args([
                "a",
                "-ma5",
                "-s-",
                mode_flag,
                rar_path.to_str().unwrap(),
                "big_incomp_4m.bin",
                "big_mixed_6m.bin",
                "small_check.txt",
            ])
            .stdout(Stdio::null())
            .status()
            .expect("run rar");
        assert!(st.success(), "rar failed creating {} archive", label);

        let before_phys = get_physical_allocated_bytes(&rar_path).unwrap();
        let dest = work.path().join(format!("rar_out_{}", label));
        let out = run_cli(&[
            "extract",
            rar_path.to_str().unwrap(),
            dest.to_str().unwrap(),
            "--reclaim-archive",
            "--stream-reclaim",
            "--stream-reclaim-interval",
            "262144",
            "--yes",
            "--json",
        ]);
        assert!(
            out.status.success(),
            "RAR5 {} --stream-reclaim failed:\nstdout: {}\nstderr: {}",
            label,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );

        let after_phys = get_physical_allocated_bytes(&rar_path).unwrap();
        assert!(
            after_phys < before_phys,
            "RAR5 {}: expected physical allocated bytes to drop (before={}, after={})",
            label,
            before_phys,
            after_phys
        );

        verify_tree_exact(&dest, &entries);
        let vj = assert_verify_json_passes(&dest);
        assert_eq!(vj["format"], "rar5");
    }
}

// ===========================================================================
// 6. Selective extraction (--include / --exclude) stress (100+ entries)
// ===========================================================================

#[test]
fn stress_selective_extraction_110_entries_special_names_and_safety() {
    let work = tempdir().unwrap();
    let zip_path = work.path().join("selective_110.zip");
    let mut entries = BTreeMap::new();
    let file = File::create(&zip_path).unwrap();
    let mut writer = ZipWriter::new(file);
    let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

    // Special filenames with [brackets], spaces, and Unicode
    let special_names = [
        "reports/[2026] Q1 Summary.txt",
        "reports/[draft] budget café.txt",
        "reports/final 日本語 report.txt",
        "reports/keep me.csv",
        "reports/temp_[ignore].tmp",
        "media/photo [01].jpg",
        "media/clip 02.tmp",
    ];
    for name in special_names {
        let data = format!("special:{}\n", name).into_bytes();
        writer.start_file(name, opts).unwrap();
        writer.write_all(&data).unwrap();
        entries.insert(name.to_string(), data);
    }

    for i in 0..103usize {
        let rel = match i % 4 {
            0 => format!("reports/report_{:03}.txt", i),
            1 => format!("reports/skip_{:03}.tmp", i),
            2 => format!("logs/app_{:03}.log", i),
            _ => format!("src/mod_{:03}.rs", i),
        };
        let data = format!("entry-{}\n", i).into_bytes();
        writer.start_file(&rel, opts).unwrap();
        writer.write_all(&data).unwrap();
        entries.insert(rel, data);
    }
    writer.finish().unwrap();
    assert_eq!(entries.len(), 110);
    let orig_bytes = fs::read(&zip_path).unwrap();

    // --reclaim-archive with --include must hard-fail at preflight
    let reclaim_dest = work.path().join("sel_reclaim");
    let reclaim_out = run_cli(&[
        "extract",
        zip_path.to_str().unwrap(),
        reclaim_dest.to_str().unwrap(),
        "--include",
        "reports/**",
        "--reclaim-archive",
        "--yes",
    ]);
    assert!(
        !reclaim_out.status.success(),
        "Selective extraction with --reclaim-archive must fail"
    );
    assert_eq!(fs::read(&zip_path).unwrap(), orig_bytes);

    // --delete-archive-after-verify with --include must keep archive intact (archive_deleted: false)
    let dest = work.path().join("sel_out");
    let out = run_cli(&[
        "extract",
        zip_path.to_str().unwrap(),
        dest.to_str().unwrap(),
        "--include",
        "reports/**",
        "--exclude",
        "**/*.tmp",
        "--delete-archive-after-verify",
        "--json",
    ]);
    assert!(
        out.status.success(),
        "Selective extract failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let summary: Value = serde_json::from_slice(&out.stdout).expect("valid summary JSON");
    assert_eq!(
        summary["archive_deleted"], false,
        "archive must NOT be deleted on selective extraction: {}",
        summary
    );
    assert!(zip_path.exists(), "source archive must remain on disk");
    assert_eq!(fs::read(&zip_path).unwrap(), orig_bytes);

    // Verify exact subset extracted and unselected absent
    let mut expected_count = 0usize;
    for (rel, data) in &entries {
        let should_exist = rel.starts_with("reports/") && !rel.ends_with(".tmp");
        let p = dest.join(rel);
        if should_exist {
            assert!(p.exists(), "Expected selected file missing: {}", rel);
            assert_eq!(fs::read(&p).unwrap(), *data, "Mismatch on {}", rel);
            expected_count += 1;
        } else {
            assert!(!p.exists(), "Unselected file should be absent: {}", rel);
        }
    }
    assert!(expected_count >= 25, "expected substantial selected subset");
    assert!(dest.join("reports/[2026] Q1 Summary.txt").exists());
    assert!(dest.join("reports/[draft] budget café.txt").exists());
    assert!(dest.join("reports/final 日本語 report.txt").exists());
    assert!(!dest.join("reports/temp_[ignore].tmp").exists());
}

// ===========================================================================
// 7. --dry-run & --report (JSON & text on check, plan, verify + no pw leak)
// ===========================================================================

#[test]
fn stress_dry_run_zero_writes_and_reports_no_password_leak() {
    let work = tempdir().unwrap();
    let zip_path = work.path().join("dry_run.zip");
    let entries = build_stress_zip(&zip_path);
    assert_eq!(entries.len(), 220);
    let orig_bytes = fs::read(&zip_path).unwrap();

    // --dry-run --reclaim-archive must create zero files and leave archive untouched
    let dry_dest = work.path().join("dry_dest_nonexistent");
    let dry_out = run_cli(&[
        "extract",
        zip_path.to_str().unwrap(),
        dry_dest.to_str().unwrap(),
        "--dry-run",
        "--reclaim-archive",
        "--reclaim-mode",
        "tail-truncate",
        "--yes",
        "--json",
    ]);
    assert!(
        dry_out.status.success(),
        "--dry-run failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&dry_out.stdout),
        String::from_utf8_lossy(&dry_out.stderr)
    );
    let dry_json: Value = serde_json::from_slice(&dry_out.stdout).expect("valid dry-run JSON");
    assert_eq!(dry_json["dry_run"], true);
    assert!(
        !dry_dest.exists(),
        "--dry-run must not create destination directory"
    );
    assert_eq!(
        fs::read(&zip_path).unwrap(),
        orig_bytes,
        "--dry-run must leave archive untouched"
    );

    // Build encrypted archive (or fall back to plain if 7z absent) for --report checks
    let password = "ReportSecret-NoLeak!88";
    let report_arc = if tool_available("7z") {
        let src = work.path().join("rep_src.txt");
        fs::write(&src, b"report password non-leak test payload\n".repeat(100)).unwrap();
        let p = work.path().join("rep_enc.zip");
        let st = Command::new("7z")
            .args([
                "a",
                "-tzip",
                &format!("-p{}", password),
                "-mem=ZipCrypto",
                p.to_str().unwrap(),
                src.to_str().unwrap(),
            ])
            .stdout(Stdio::null())
            .status()
            .unwrap();
        assert!(st.success());
        p
    } else {
        zip_path.clone()
    };
    let use_pw = tool_available("7z");

    let ext_dest = work.path().join("rep_extracted");
    let ext_out = if use_pw {
        run_cli_with_stdin(
            &[
                "extract",
                report_arc.to_str().unwrap(),
                ext_dest.to_str().unwrap(),
                "--password-stdin",
            ],
            &format!("{}\n", password),
        )
    } else {
        run_cli(&[
            "extract",
            report_arc.to_str().unwrap(),
            ext_dest.to_str().unwrap(),
        ])
    };
    assert!(ext_out.status.success());

    let reports_dir = work.path().join("reports");
    for (cmd_name, target, extra_dest) in [
        (
            "check",
            report_arc.to_str().unwrap(),
            Some(ext_dest.to_str().unwrap()),
        ),
        (
            "plan",
            report_arc.to_str().unwrap(),
            Some(ext_dest.to_str().unwrap()),
        ),
        ("verify", ext_dest.to_str().unwrap(), None),
    ] {
        for (ext, json_flag) in [("json", true), ("txt", false)] {
            let rep_path = reports_dir.join(format!("{}_report.{}", cmd_name, ext));
            let mut args = vec![cmd_name, target];
            if let Some(d) = extra_dest {
                args.push(d);
            }
            args.push("--report");
            args.push(rep_path.to_str().unwrap());
            if json_flag {
                args.push("--json");
            }
            if use_pw && cmd_name != "verify" {
                args.push("--password-stdin");
            }

            let out = if use_pw && cmd_name != "verify" {
                run_cli_with_stdin(&args, &format!("{}\n", password))
            } else {
                run_cli(&args)
            };
            assert!(
                out.status.success(),
                "{} --report ({}) failed:\nstdout: {}\nstderr: {}",
                cmd_name,
                ext,
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            let content = fs::read_to_string(&rep_path).expect("report file written");
            assert!(!content.is_empty(), "{} report is empty", cmd_name);
            if json_flag {
                let parsed: Value = serde_json::from_str(&content)
                    .unwrap_or_else(|e| panic!("{} JSON report invalid: {}", cmd_name, e));
                assert!(
                    parsed.is_object(),
                    "{} JSON report should be object",
                    cmd_name
                );
            }
            if use_pw {
                assert!(
                    !content.contains(password),
                    "Password leaked in {} {} report!",
                    cmd_name,
                    ext
                );
                assert_output_no_secret(&out, password, &format!("{}-{}", cmd_name, ext));
            }
        }
    }
}
