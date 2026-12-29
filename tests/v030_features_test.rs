//! End-to-end integration test suite for Unpackr v0.3.0 features:
//! 1. ZIP progressive tail truncation (`--reclaim-mode tail-truncate`) + interrupt/resume
//! 2. Encrypted ZIP (`ZipCrypto`, `WinZip AES` AE-1 & AE-2) via `--password-stdin`
//! 3. `.tar`, `.tar.gz`, `.tar.bz2`, `.tar.xz`, `.tar.zst` + traversal block + reclaim reject
//! 4. `.7z` (non-solid, solid, `-p`, `-mhe=on -p`) + reclaim reject
//! 5. RAR5 mid-entry `--stream-reclaim` (`-m0` and `-m3`)
//! 6. Selective extraction (`--include` / `--exclude`) + safety refusals
//! 7. `--dry-run` simulation (zero writes, untouched archive)
//! 8. `--report <PATH>` (JSON & text) on `check`, `plan`, `verify`
//! 9. Disabled-feature graceful errors (`--no-default-features`)

use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::sync::Arc;

use serde_json::Value;
use tempfile::tempdir;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

#[cfg(any(not(feature = "tar"), not(feature = "sevenz"), not(feature = "rar")))]
use unpackr::archive::ArchiveInspector;
#[cfg(any(not(feature = "tar"), not(feature = "sevenz"), not(feature = "rar")))]
use unpackr::extraction::ExtractionError;
use unpackr::extraction::{CollisionPolicy, ExtractionEngine, ExtractionOptions, ResumeOptions};
use unpackr::reclamation::ReclaimMode;
#[cfg(feature = "rar")]
use unpackr::reclamation::{get_physical_allocated_bytes, supports_sparse_files};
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
    {
        let stdin = child.stdin.as_mut().expect("piped stdin");
        stdin
            .write_all(stdin_data.as_bytes())
            .expect("write stdin password");
    }
    child.wait_with_output().expect("wait for unpackr")
}

fn make_pseudo_random(len: usize, seed: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut x = seed;
    for _ in 0..len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out.push((x >> 24) as u8);
    }
    out
}

fn make_multi_entry_zip(path: &Path) -> Vec<(String, Vec<u8>)> {
    let entries = vec![
        (
            "docs/readme.txt".to_string(),
            b"Unpackr v0.3.0 tail truncate test\n".repeat(400),
        ),
        (
            "data/alpha.bin".to_string(),
            make_pseudo_random(180 * 1024, 0x1111_2222_3333_4444),
        ),
        (
            "data/beta.bin".to_string(),
            make_pseudo_random(240 * 1024, 0x5555_6666_7777_8888),
        ),
        (
            "nested/deep/gamma.bin".to_string(),
            make_pseudo_random(160 * 1024, 0x9999_AAAA_BBBB_CCCC),
        ),
        ("empty.dat".to_string(), Vec::new()),
    ];

    let file = File::create(path).expect("create zip");
    let mut writer = ZipWriter::new(file);
    let stored = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    let deflated = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

    for (idx, (name, bytes)) in entries.iter().enumerate() {
        let opts = if idx % 2 == 0 { stored } else { deflated };
        writer.start_file(name, opts).expect("start zip entry");
        writer.write_all(bytes).expect("write zip entry");
    }
    writer.finish().expect("finish zip");
    entries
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
                "Unexpected extracted/temp file left behind at {:?}",
                entry.path()
            );
        }
    }
}

fn assert_verify_json_passes(dest: &Path) -> Value {
    let out = run_cli(&["verify", dest.to_str().unwrap(), "--json"]);
    assert!(
        out.status.success(),
        "verify --json failed:\nstdout: {}\nstderr: {}",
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

/// Patches a single-entry WinZip AES ZIP (produced by `7z -mem=AES256`) from AE-2 to AE-1
/// in both Local File Header and Central Directory, populating the real CRC-32.
#[cfg(feature = "zip-aes")]
fn patch_aes_zip_to_ae1(bytes: &mut [u8], plaintext_crc32: u32) {
    let crc_bytes = plaintext_crc32.to_le_bytes();
    let mut patched_extra = 0usize;
    let mut i = 0usize;
    while i + 11 <= bytes.len() {
        if &bytes[i..i + 4] == b"\x01\x99\x07\x00" && &bytes[i + 6..i + 8] == b"AE" {
            let ver = u16::from_le_bytes([bytes[i + 4], bytes[i + 5]]);
            if ver == 2 {
                bytes[i + 4] = 1;
                bytes[i + 5] = 0;
                patched_extra += 1;
            }
            i += 11;
        } else {
            i += 1;
        }
    }
    assert!(
        patched_extra >= 2,
        "expected both LFH and CD 0x9901 extra fields, patched {}",
        patched_extra
    );

    // Patch LFH CRC-32 (offset +14 from PK\x03\x04)
    let mut pos = 0usize;
    let mut lfh_count = 0usize;
    while pos + 30 <= bytes.len() {
        if &bytes[pos..pos + 4] == b"PK\x03\x04" {
            bytes[pos + 14..pos + 18].copy_from_slice(&crc_bytes);
            lfh_count += 1;
            pos += 30;
        } else if &bytes[pos..pos + 4] == b"PK\x01\x02" && pos + 46 <= bytes.len() {
            bytes[pos + 16..pos + 20].copy_from_slice(&crc_bytes);
            pos += 46;
        } else {
            pos += 1;
        }
    }
    assert_eq!(lfh_count, 1, "expected single LFH in AES fixture");
}

// ---------------------------------------------------------------------------
// 1. ZIP TailTruncate (+ interrupt & resume after CD is truncated)
// ---------------------------------------------------------------------------

#[test]
fn test_zip_tail_truncate_shrinks_to_zero_and_verifies() {
    let work = tempdir().unwrap();
    let zip_path = work.path().join("multi.zip");
    let entries = make_multi_entry_zip(&zip_path);
    let orig_len = fs::metadata(&zip_path).unwrap().len();
    assert!(orig_len > 100_000);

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

    // Archive must be shrunk all the way down to 0 bytes.
    let final_len = fs::metadata(&zip_path).unwrap().len();
    assert_eq!(
        final_len, 0,
        "expected tail-truncated ZIP to shrink to 0 bytes, got {}",
        final_len
    );

    for (rel, expected) in &entries {
        assert_eq!(
            fs::read(dest.join(rel)).unwrap(),
            *expected,
            "byte mismatch on {}",
            rel
        );
    }

    let manifest_text = fs::read_to_string(dest.join(".unpackr/manifest.json")).unwrap();
    let manifest_json: Value = serde_json::from_str(&manifest_text).unwrap();
    assert_eq!(manifest_json["reclaim_mode"], "tail-truncate");
    assert_eq!(manifest_json["tail_truncated_offset"], 0);

    let vj = assert_verify_json_passes(&dest);
    assert_eq!(vj["format"], "zip");
}

#[test]
fn test_zip_tail_truncate_cancel_and_resume_after_cd_truncated() {
    let work = tempdir().unwrap();
    let zip_path = work.path().join("multi_resume.zip");
    let entries = make_multi_entry_zip(&zip_path);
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

    let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let cancel_cb = Arc::clone(&cancel);
    let mut saw_reclaim = false;
    let err = ExtractionEngine::extract_with_progress_and_cancel(
        &zip_path,
        &opts,
        |p| {
            if p.reclaimed_archive_bytes > 0 {
                saw_reclaim = true;
                cancel_cb.store(true, std::sync::atomic::Ordering::Relaxed);
            }
        },
        Some(cancel),
    );
    assert!(
        saw_reclaim,
        "expected at least one tail-truncate step before cancel"
    );
    assert!(err.is_err(), "expected cancellation error");

    let mid_len = fs::metadata(&zip_path).unwrap().len();
    assert!(
        mid_len < orig_len && mid_len > 0,
        "expected archive partially truncated ({} < {} and > 0)",
        mid_len,
        orig_len
    );

    let tracker_pre = StateTracker::load_from_file(&dest.join(".unpackr/manifest.json")).unwrap();
    assert_eq!(
        tracker_pre.manifest.reclaim_mode,
        Some(ReclaimMode::TailTruncate)
    );
    assert!(tracker_pre.manifest.tail_truncated_offset.is_some());
    assert!(tracker_pre.manifest.reclaimed_count() >= 1);
    assert!(tracker_pre.manifest.pending_count() >= 1);

    // Confirm CD is genuinely gone before resume.
    assert!(
        unpackr::archive::ArchiveInspector::inspect(&zip_path).is_err(),
        "expected Central Directory to already be truncated"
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
    .expect("resume tail-truncated ZIP after CD gone");

    assert_eq!(
        fs::metadata(&zip_path).unwrap().len(),
        0,
        "resumed tail-truncate should finish shrinking archive to 0 bytes"
    );
    for (rel, expected) in &entries {
        assert_eq!(
            fs::read(dest.join(rel)).unwrap(),
            *expected,
            "byte mismatch after tail-truncate resume on {}",
            rel
        );
    }
    assert_verify_json_passes(&dest);
}

// ---------------------------------------------------------------------------
// 2. Encrypted ZIP (`ZipCrypto` & `WinZip AES` AE-1 / AE-2)
// ---------------------------------------------------------------------------

#[test]
fn test_encrypted_zip_zipcrypto_and_winzip_aes_cli_password_stdin() {
    if !tool_available("7z") {
        eprintln!("SKIPPING encrypted ZIP test: `7z` not on PATH");
        return;
    }

    let password = "TestPass123";
    let wrong_password = "WrongPassword999";
    let payload =
        b"Top-secret ZIP payload for ZipCrypto and WinZip AES verification.\n".repeat(120);
    let payload_crc = crc32fast::hash(&payload);

    let work = tempdir().unwrap();
    let src_file = work.path().join("secret.txt");
    fs::write(&src_file, &payload).unwrap();

    // Build ZipCrypto archive via 7z.
    let zipcrypto_path = work.path().join("zipcrypto.zip");
    let zc_status = Command::new("7z")
        .args([
            "a",
            "-tzip",
            "-pTestPass123",
            "-mem=ZipCrypto",
            zipcrypto_path.to_str().unwrap(),
            src_file.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .status()
        .expect("run 7z ZipCrypto");
    assert!(zc_status.success(), "7z failed to create ZipCrypto archive");

    #[cfg_attr(not(feature = "zip-aes"), allow(unused_mut))]
    let mut cases: Vec<(&str, std::path::PathBuf)> = vec![("ZipCrypto", zipcrypto_path)];

    #[cfg(feature = "zip-aes")]
    {
        let aes2_path = work.path().join("winzip_ae2.zip");
        let aes_status = Command::new("7z")
            .args([
                "a",
                "-tzip",
                "-pTestPass123",
                "-mem=AES256",
                aes2_path.to_str().unwrap(),
                src_file.to_str().unwrap(),
            ])
            .stdout(Stdio::null())
            .status()
            .expect("run 7z AES256");
        assert!(aes_status.success(), "7z failed to create AES256 archive");

        // Synthesize AE-1 variant by patching the AE-2 version tag and CRC-32.
        let mut ae1_bytes = fs::read(&aes2_path).unwrap();
        patch_aes_zip_to_ae1(&mut ae1_bytes, payload_crc);
        let ae1_path = work.path().join("winzip_ae1.zip");
        fs::write(&ae1_path, &ae1_bytes).unwrap();

        cases.push(("WinZip-AE2", aes2_path));
        cases.push(("WinZip-AE1", ae1_path));
    }

    let _ = payload_crc;

    for (label, arc_path) in &cases {
        let orig_bytes = fs::read(arc_path).unwrap();

        // Wrong password fails cleanly, no echo, no temp/payload files, archive untouched.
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
        let w_stdout = String::from_utf8_lossy(&wrong_out.stdout);
        let w_stderr = String::from_utf8_lossy(&wrong_out.stderr);
        assert!(
            !w_stdout.contains(wrong_password) && !w_stderr.contains(wrong_password),
            "{}: wrong password leaked in output",
            label
        );
        assert_no_payload_or_temp_files(&wrong_dest);
        assert_eq!(fs::read(arc_path).unwrap(), orig_bytes);

        // --reclaim-archive must be rejected even with valid password.
        let rec_dest = work.path().join(format!("{}_reclaim", label));
        let rec_out = run_cli_with_stdin(
            &[
                "extract",
                arc_path.to_str().unwrap(),
                rec_dest.to_str().unwrap(),
                "--password-stdin",
                "--reclaim-archive",
                "--yes",
            ],
            &format!("{}\n", password),
        );
        assert!(
            !rec_out.status.success(),
            "{}: --reclaim-archive must be rejected on encrypted ZIP",
            label
        );
        assert!(
            !rec_dest.exists(),
            "{}: dest must not be created on reclaim rejection",
            label
        );
        assert_eq!(fs::read(arc_path).unwrap(), orig_bytes);

        // Valid extraction via --password-stdin succeeds and matches byte-for-byte.
        let ok_dest = work.path().join(format!("{}_ok", label));
        let ok_out = run_cli_with_stdin(
            &[
                "extract",
                arc_path.to_str().unwrap(),
                ok_dest.to_str().unwrap(),
                "--password-stdin",
            ],
            &format!("{}\r\n", password),
        );
        assert!(
            ok_out.status.success(),
            "{}: extract with valid password failed:\nstdout: {}\nstderr: {}",
            label,
            String::from_utf8_lossy(&ok_out.stdout),
            String::from_utf8_lossy(&ok_out.stderr)
        );
        assert_eq!(
            fs::read(ok_dest.join("secret.txt")).unwrap(),
            payload,
            "{}: extracted payload mismatch",
            label
        );

        let manifest_text = fs::read_to_string(ok_dest.join(".unpackr/manifest.json")).unwrap();
        assert!(
            !manifest_text.contains(password),
            "{}: password leaked into manifest.json",
            label
        );
        assert_verify_json_passes(&ok_dest);
        assert_eq!(fs::read(arc_path).unwrap(), orig_bytes);
    }
}

// ---------------------------------------------------------------------------
// 3. TAR family (`.tar`, `.tar.gz`, `.tar.bz2`, `.tar.xz`, `.tar.zst`)
// ---------------------------------------------------------------------------

#[cfg(feature = "tar")]
#[test]
fn test_tar_variants_extract_verify_traversal_and_reclaim_reject() {
    if !tool_available("tar") {
        eprintln!("SKIPPING TAR tests: `tar` not on PATH");
        return;
    }

    let work = tempdir().unwrap();
    let src = work.path().join("src");
    fs::create_dir_all(src.join("docs")).unwrap();
    fs::create_dir_all(src.join("bin")).unwrap();
    let hello = b"Hello from TAR archive!\n".repeat(100);
    let random_bin = make_pseudo_random(64 * 1024, 0xABCD_EF01_2345_6789);
    fs::write(src.join("docs/hello.txt"), &hello).unwrap();
    fs::write(src.join("bin/blob.bin"), &random_bin).unwrap();
    fs::write(src.join("empty.dat"), b"").unwrap();

    let variants: &[(&str, &str, Option<&str>)] = &[
        ("archive.tar", "-cf", None),
        ("archive.tar.gz", "-czf", Some("gzip")),
        ("archive.tar.bz2", "-cjf", Some("bzip2")),
        ("archive.tar.xz", "-cJf", Some("xz")),
        ("archive.tar.zst", "--zstd", Some("zstd")),
    ];

    for (name, flag, required_tool) in variants {
        if let Some(tool) = required_tool {
            if !tool_available(tool) {
                eprintln!("SKIPPING {}: `{}` not on PATH", name, tool);
                continue;
            }
        }

        let arc_path = work.path().join(name);
        let mut cmd = Command::new("tar");
        if *flag == "--zstd" {
            cmd.args([
                "--zstd",
                "-cf",
                arc_path.to_str().unwrap(),
                "-C",
                src.to_str().unwrap(),
                "docs",
                "bin",
                "empty.dat",
            ]);
        } else {
            cmd.args([
                flag,
                arc_path.to_str().unwrap(),
                "-C",
                src.to_str().unwrap(),
                "docs",
                "bin",
                "empty.dat",
            ]);
        }
        let status = cmd.status().expect("run tar");
        assert!(status.success(), "tar failed to create {}", name);
        let orig_bytes = fs::read(&arc_path).unwrap();

        // --reclaim-archive must be rejected cleanly.
        let rec_dest = work.path().join(format!("{}_rec", name));
        let rec_out = run_cli(&[
            "extract",
            arc_path.to_str().unwrap(),
            rec_dest.to_str().unwrap(),
            "--reclaim-archive",
            "--yes",
        ]);
        assert!(
            !rec_out.status.success(),
            "{}: --reclaim-archive must fail closed",
            name
        );
        assert!(!rec_dest.exists());
        assert_eq!(fs::read(&arc_path).unwrap(), orig_bytes);

        // Extract and verify byte-for-byte.
        let dest = work.path().join(format!("{}_out", name));
        let out = run_cli(&[
            "extract",
            arc_path.to_str().unwrap(),
            dest.to_str().unwrap(),
        ]);
        assert!(
            out.status.success(),
            "{}: extract failed:\nstdout: {}\nstderr: {}",
            name,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(fs::read(dest.join("docs/hello.txt")).unwrap(), hello);
        assert_eq!(fs::read(dest.join("bin/blob.bin")).unwrap(), random_bin);
        assert_eq!(fs::read(dest.join("empty.dat")).unwrap(), b"");
        assert_verify_json_passes(&dest);
    }

    // Build a raw ustar TAR containing a `../escape.txt` traversal entry and ensure it is blocked.
    let escape_tar = work.path().join("traversal.tar");
    let mut header = [0u8; 512];
    let entry_name = b"../escape.txt";
    header[..entry_name.len()].copy_from_slice(entry_name);
    header[100..107].copy_from_slice(b"0000644");
    header[108..115].copy_from_slice(b"0000000");
    header[116..123].copy_from_slice(b"0000000");
    let payload = b"escaped!";
    header[124..135].copy_from_slice(format!("{:011o}", payload.len()).as_bytes());
    header[136..147].copy_from_slice(b"00000000000");
    header[148..156].fill(b' ');
    header[156] = b'0';
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    let chksum: u32 = header.iter().map(|&b| b as u32).sum();
    header[148..156].copy_from_slice(format!("{:06o}\0 ", chksum).as_bytes());

    let mut data_block = [0u8; 512];
    data_block[..payload.len()].copy_from_slice(payload);

    let mut tar_bytes = Vec::with_capacity(512 * 4);
    tar_bytes.extend_from_slice(&header);
    tar_bytes.extend_from_slice(&data_block);
    tar_bytes.extend_from_slice(&[0u8; 1024]);
    fs::write(&escape_tar, &tar_bytes).unwrap();

    let sandbox = work.path().join("sandbox");
    let nested_dest = sandbox.join("inner");
    fs::create_dir_all(&nested_dest).unwrap();
    let esc_out = run_cli(&[
        "extract",
        escape_tar.to_str().unwrap(),
        nested_dest.to_str().unwrap(),
    ]);
    assert!(
        !esc_out.status.success(),
        "TAR traversal entry must be rejected"
    );
    assert!(
        !sandbox.join("escape.txt").exists(),
        "TAR traversal wrote outside destination!"
    );
}

#[cfg(not(feature = "tar"))]
#[test]
fn test_tar_disabled_feature_returns_clear_error() {
    let work = tempdir().unwrap();
    let tar_path = work.path().join("disabled.tar");
    let mut header = [0u8; 512];
    header[257..262].copy_from_slice(b"ustar");
    let mut data = Vec::with_capacity(1536);
    data.extend_from_slice(&header);
    data.extend_from_slice(&[0u8; 1024]);
    fs::write(&tar_path, &data).unwrap();

    let insp_err = ArchiveInspector::inspect(&tar_path)
        .expect_err("TAR inspect should fail without tar feature");
    let msg = insp_err.to_string().to_ascii_lowercase();
    assert!(
        msg.contains("tar") && msg.contains("not enabled"),
        "{}",
        insp_err
    );

    let ext_err = ExtractionEngine::extract(
        &tar_path,
        &ExtractionOptions {
            destination: work.path().join("out"),
            collision_policy: CollisionPolicy::Fail,
            quiet: true,
            ..Default::default()
        },
    )
    .expect_err("TAR extract should fail without tar feature");
    assert!(
        matches!(ext_err, ExtractionError::TarFeatureDisabled),
        "expected TarFeatureDisabled, got {:?}",
        ext_err
    );

    let cli_out = run_cli(&["inspect", tar_path.to_str().unwrap()]);
    assert!(!cli_out.status.success());
    let stderr = String::from_utf8_lossy(&cli_out.stderr).to_ascii_lowercase();
    assert!(
        stderr.contains("tar") && stderr.contains("not enabled"),
        "{}",
        stderr
    );
}

// ---------------------------------------------------------------------------
// 4. 7-Zip (`.7z`: non-solid, solid, `-p`, `-mhe=on -p`)
// ---------------------------------------------------------------------------

#[cfg(feature = "sevenz")]
#[test]
fn test_sevenz_variants_extract_verify_and_reclaim_reject() {
    if !tool_available("7z") {
        eprintln!("SKIPPING 7Z tests: `7z` not on PATH");
        return;
    }

    let password = "TestPass123";
    let wrong_password = "WrongPassword999";
    let work = tempdir().unwrap();
    let src = work.path().join("src");
    fs::create_dir_all(src.join("notes")).unwrap();
    let note = b"SevenZ test payload text\n".repeat(150);
    let blob = make_pseudo_random(48 * 1024, 0xCAFE_1234_5678_90AB);
    fs::write(src.join("notes/info.txt"), &note).unwrap();
    fs::write(src.join("data.bin"), &blob).unwrap();

    let cases: &[(&str, &[&str], bool)] = &[
        ("nonsolid.7z", &["-ms=off"], false),
        ("solid.7z", &["-ms=on"], false),
        ("encrypted.7z", &["-ms=off", "-pTestPass123"], true),
        (
            "encrypted_headers.7z",
            &["-ms=off", "-mhe=on", "-pTestPass123"],
            true,
        ),
    ];

    for (name, extra_args, encrypted) in cases {
        let arc_path = work.path().join(name);
        let mut cmd = Command::new("7z");
        cmd.arg("a").arg("-t7z");
        for arg in *extra_args {
            cmd.arg(arg);
        }
        cmd.arg(arc_path.to_str().unwrap())
            .arg("notes")
            .arg("data.bin")
            .current_dir(&src)
            .stdout(Stdio::null());
        let status = cmd.status().expect("run 7z");
        assert!(status.success(), "7z failed to create {}", name);
        let orig_bytes = fs::read(&arc_path).unwrap();

        // --reclaim-archive must be rejected cleanly.
        let rec_dest = work.path().join(format!("{}_rec", name));
        let rec_out = if *encrypted {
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
            "{}: --reclaim-archive must fail closed",
            name
        );
        assert!(!rec_dest.exists());
        assert_eq!(fs::read(&arc_path).unwrap(), orig_bytes);

        if *encrypted {
            let wrong_dest = work.path().join(format!("{}_wrong", name));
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
                "{}: wrong password must fail",
                name
            );
            let w_stdout = String::from_utf8_lossy(&wrong_out.stdout);
            let w_stderr = String::from_utf8_lossy(&wrong_out.stderr);
            assert!(!w_stdout.contains(wrong_password) && !w_stderr.contains(wrong_password));
            assert_no_payload_or_temp_files(&wrong_dest);
        }

        let dest = work.path().join(format!("{}_out", name));
        let out = if *encrypted {
            run_cli_with_stdin(
                &[
                    "extract",
                    arc_path.to_str().unwrap(),
                    dest.to_str().unwrap(),
                    "--password-stdin",
                ],
                &format!("{}\n", password),
            )
        } else {
            run_cli(&[
                "extract",
                arc_path.to_str().unwrap(),
                dest.to_str().unwrap(),
            ])
        };
        assert!(
            out.status.success(),
            "{}: extract failed:\nstdout: {}\nstderr: {}",
            name,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(fs::read(dest.join("notes/info.txt")).unwrap(), note);
        assert_eq!(fs::read(dest.join("data.bin")).unwrap(), blob);

        if *encrypted {
            let manifest_text = fs::read_to_string(dest.join(".unpackr/manifest.json")).unwrap();
            assert!(
                !manifest_text.contains(password),
                "{}: password leaked in manifest.json",
                name
            );
        }
        assert_verify_json_passes(&dest);
    }
}

#[cfg(not(feature = "sevenz"))]
#[test]
fn test_sevenz_disabled_feature_returns_clear_error() {
    let work = tempdir().unwrap();
    let sz_path = work.path().join("disabled.7z");
    let mut data = Vec::from(*b"7z\xbc\xaf\x27\x1c");
    data.extend_from_slice(&[0u8; 32]);
    fs::write(&sz_path, &data).unwrap();

    let insp_err = ArchiveInspector::inspect(&sz_path)
        .expect_err("7Z inspect should fail without sevenz feature");
    let msg = insp_err.to_string().to_ascii_lowercase();
    assert!(
        (msg.contains("7-zip") || msg.contains("sevenz")) && msg.contains("not enabled"),
        "{}",
        insp_err
    );

    let ext_err = ExtractionEngine::extract(
        &sz_path,
        &ExtractionOptions {
            destination: work.path().join("out"),
            collision_policy: CollisionPolicy::Fail,
            quiet: true,
            ..Default::default()
        },
    )
    .expect_err("7Z extract should fail without sevenz feature");
    assert!(
        matches!(ext_err, ExtractionError::SevenZFeatureDisabled),
        "expected SevenZFeatureDisabled, got {:?}",
        ext_err
    );

    let cli_out = run_cli(&["inspect", sz_path.to_str().unwrap()]);
    assert!(!cli_out.status.success());
    let stderr = String::from_utf8_lossy(&cli_out.stderr).to_ascii_lowercase();
    assert!(
        (stderr.contains("7-zip") || stderr.contains("sevenz")) && stderr.contains("not enabled"),
        "{}",
        stderr
    );
}

// ---------------------------------------------------------------------------
// 5. RAR5 mid-entry `--stream-reclaim` (`-m0` & `-m3`) + disabled RAR check
// ---------------------------------------------------------------------------

#[cfg(feature = "rar")]
#[test]
fn test_rar5_cli_stream_reclaim_m0_and_m3() {
    if !tool_available("rar") {
        eprintln!("SKIPPING RAR5 stream-reclaim CLI test: `rar` not on PATH");
        return;
    }

    let work = tempdir().unwrap();
    let payload = make_pseudo_random(2 * 1024 * 1024, 0xDEAD_BEEF_CAFE_0001);
    fs::write(work.path().join("big.bin"), &payload).unwrap();

    for method in ["-m0", "-m3"] {
        let arc_name = format!("stream_{}.rar", &method[1..]);
        let arc_path = work.path().join(&arc_name);
        let status = Command::new("rar")
            .current_dir(work.path())
            .args(["a", "-ma5", "-s-", method, &arc_name, "big.bin"])
            .stdout(Stdio::null())
            .status()
            .expect("invoke rar");
        assert!(status.success(), "rar failed for {}", method);

        let initial_phys = get_physical_allocated_bytes(&arc_path).unwrap();
        let dest = work.path().join(format!("out_{}", &method[1..]));
        let out = run_cli(&[
            "extract",
            arc_path.to_str().unwrap(),
            dest.to_str().unwrap(),
            "--reclaim-archive",
            "--stream-reclaim",
            "--stream-reclaim-interval",
            "256KiB",
            "--yes",
            "--json",
        ]);
        assert!(
            out.status.success(),
            "RAR5 {} stream-reclaim failed:\nstdout: {}\nstderr: {}",
            method,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let summary: Value = serde_json::from_slice(&out.stdout).expect("valid extract JSON");
        assert_eq!(summary["extracted_files"], 1);
        assert!(
            summary["reclaimed_archive_bytes"].as_u64().unwrap_or(0) > 0,
            "expected reclaimed_archive_bytes > 0 for RAR5 {}",
            method
        );
        assert_eq!(fs::read(dest.join("big.bin")).unwrap(), payload);
        assert_verify_json_passes(&dest);

        if supports_sparse_files(&arc_path) == Some(true) {
            let post_phys = get_physical_allocated_bytes(&arc_path).unwrap();
            assert!(
                post_phys < initial_phys,
                "RAR5 {}: expected physical bytes ({}) < initial ({})",
                method,
                post_phys,
                initial_phys
            );
        }
    }
}

#[cfg(not(feature = "rar"))]
#[test]
fn test_rar_disabled_feature_returns_clear_error_v030() {
    let work = tempdir().unwrap();
    let rar_path = work.path().join("disabled.rar");
    let mut data = Vec::from(*b"Rar!\x1a\x07\x01\x00");
    data.extend_from_slice(&[0u8; 32]);
    fs::write(&rar_path, &data).unwrap();

    let insp_err = ArchiveInspector::inspect(&rar_path)
        .expect_err("RAR inspect should fail without rar feature");
    let msg = insp_err.to_string().to_ascii_lowercase();
    assert!(
        msg.contains("rar") && msg.contains("not enabled"),
        "{}",
        insp_err
    );

    let ext_err = ExtractionEngine::extract(
        &rar_path,
        &ExtractionOptions {
            destination: work.path().join("out"),
            collision_policy: CollisionPolicy::Fail,
            quiet: true,
            ..Default::default()
        },
    )
    .expect_err("RAR extract should fail without rar feature");
    assert!(
        matches!(ext_err, ExtractionError::RarFeatureDisabled),
        "expected RarFeatureDisabled, got {:?}",
        ext_err
    );
}

// ---------------------------------------------------------------------------
// 6. Selective extraction (`--include` / `--exclude`) & safety refusals
// ---------------------------------------------------------------------------

#[test]
fn test_selective_extraction_include_exclude_and_safety_refusals() {
    let work = tempdir().unwrap();
    let zip_path = work.path().join("select.zip");
    {
        let file = File::create(&zip_path).unwrap();
        let mut w = ZipWriter::new(file);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        for (name, body) in [
            ("docs/keep.txt", "keep-doc"),
            ("docs/secret.txt", "skip-secret"),
            ("src/main.rs", "fn main() {}"),
            ("notes.txt", "keep-root-txt"),
            ("temp/cache.tmp", "skip-cache"),
        ] {
            w.start_file(name, opts).unwrap();
            w.write_all(body.as_bytes()).unwrap();
        }
        w.finish().unwrap();
    }
    let orig_bytes = fs::read(&zip_path).unwrap();

    // Refuse --reclaim-archive at preflight when filters are active.
    for extra in [
        vec!["--include", "docs/**", "--reclaim-archive", "--yes"],
        vec!["--exclude", "*.tmp", "--reclaim-archive", "--yes"],
    ] {
        let reject_dest = work.path().join("reject");
        let mut args = vec![
            "extract",
            zip_path.to_str().unwrap(),
            reject_dest.to_str().unwrap(),
        ];
        args.extend(extra.iter().copied());
        let out = run_cli(&args);
        assert!(
            !out.status.success(),
            "expected selective filter refusal for {:?}",
            extra
        );
        assert!(!reject_dest.exists());
        assert_eq!(fs::read(&zip_path).unwrap(), orig_bytes);
    }

    // With --delete-archive-after-verify and active filters, the archive must NEVER be deleted.
    for (label, extra) in [
        (
            "del_include",
            vec![
                "--include",
                "*.txt",
                "--delete-archive-after-verify",
                "--json",
            ],
        ),
        (
            "del_exclude",
            vec![
                "--exclude",
                "*.tmp",
                "--delete-archive-after-verify",
                "--json",
            ],
        ),
    ] {
        let del_dest = work.path().join(label);
        let mut args = vec![
            "extract",
            zip_path.to_str().unwrap(),
            del_dest.to_str().unwrap(),
        ];
        args.extend(extra.iter().copied());
        let out = run_cli(&args);
        assert!(
            out.status.success(),
            "selective extract with --delete-archive-after-verify failed for {:?}:\nstderr: {}",
            extra,
            String::from_utf8_lossy(&out.stderr)
        );
        let summary: Value = serde_json::from_slice(&out.stdout).expect("valid extract JSON");
        assert_eq!(summary["archive_deleted"], false);
        assert!(
            zip_path.exists(),
            "source archive must NOT be deleted when filters are active ({:?})",
            extra
        );
        assert_eq!(fs::read(&zip_path).unwrap(), orig_bytes);
    }

    // Extract subset with --include + --exclude (exclude overrides include).
    let dest = work.path().join("filtered");
    let out = run_cli(&[
        "extract",
        zip_path.to_str().unwrap(),
        dest.to_str().unwrap(),
        "--include",
        "docs/**",
        "--include",
        "notes.txt",
        "--exclude",
        "docs/secret.txt",
    ]);
    assert!(
        out.status.success(),
        "selective extract failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        fs::read_to_string(dest.join("docs/keep.txt")).unwrap(),
        "keep-doc"
    );
    assert_eq!(
        fs::read_to_string(dest.join("notes.txt")).unwrap(),
        "keep-root-txt"
    );
    assert!(!dest.join("docs/secret.txt").exists());
    assert!(!dest.join("src/main.rs").exists());
    assert!(!dest.join("temp/cache.tmp").exists());
    assert_verify_json_passes(&dest);
}

// ---------------------------------------------------------------------------
// 7. `--dry-run` simulation (zero writes, untouched archive)
// ---------------------------------------------------------------------------

#[test]
fn test_dry_run_creates_nothing_and_leaves_archive_untouched() {
    let work = tempdir().unwrap();
    let zip_path = work.path().join("dry.zip");
    make_multi_entry_zip(&zip_path);
    let orig_bytes = fs::read(&zip_path).unwrap();

    let dest = work.path().join("never_created_dest");
    let out = run_cli(&[
        "extract",
        zip_path.to_str().unwrap(),
        dest.to_str().unwrap(),
        "--dry-run",
        "--include",
        "docs/**",
    ]);
    assert!(
        out.status.success(),
        "--dry-run failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("DRY RUN"),
        "expected dry-run banner in stdout:\n{}",
        stdout
    );
    assert!(
        !dest.exists(),
        "destination dir must not be created during --dry-run"
    );
    assert_eq!(
        fs::read(&zip_path).unwrap(),
        orig_bytes,
        "archive must remain untouched after --dry-run"
    );
}

// ---------------------------------------------------------------------------
// 8. `--report <PATH>` on `check`, `plan`, and `verify` (JSON & text)
// ---------------------------------------------------------------------------

#[test]
fn test_report_export_check_plan_verify_json_and_text_no_password_leak() {
    let work = tempdir().unwrap();
    let zip_path = work.path().join("report.zip");
    make_multi_entry_zip(&zip_path);

    let dest = work.path().join("out");
    let ext_out = run_cli(&[
        "extract",
        zip_path.to_str().unwrap(),
        dest.to_str().unwrap(),
    ]);
    assert!(ext_out.status.success());

    // 1. check: JSON & text reports in nested missing dirs
    let check_json_path = work.path().join("reports/nested/check.json");
    let check_txt_path = work.path().join("reports/nested/check.txt");
    let cj_out = run_cli(&[
        "check",
        zip_path.to_str().unwrap(),
        dest.to_str().unwrap(),
        "--report",
        check_json_path.to_str().unwrap(),
    ]);
    assert!(cj_out.status.success(), "check --report json failed");
    let cj: Value =
        serde_json::from_str(&fs::read_to_string(&check_json_path).unwrap()).expect("valid JSON");
    assert!(cj.get("verdict").is_some());

    let ct_out = run_cli(&[
        "check",
        zip_path.to_str().unwrap(),
        dest.to_str().unwrap(),
        "--report",
        check_txt_path.to_str().unwrap(),
    ]);
    assert!(ct_out.status.success(), "check --report txt failed");
    let ct = fs::read_to_string(&check_txt_path).unwrap();
    assert!(!ct.trim().is_empty());
    assert!(
        serde_json::from_str::<Value>(&ct).is_err(),
        "expected plain text, not JSON"
    );

    // 2. plan: JSON & text reports
    let plan_json_path = work.path().join("reports/plan/plan.json");
    let plan_txt_path = work.path().join("reports/plan/plan.txt");
    let pj_out = run_cli(&[
        "plan",
        zip_path.to_str().unwrap(),
        dest.to_str().unwrap(),
        "--report",
        plan_json_path.to_str().unwrap(),
    ]);
    assert!(pj_out.status.success(), "plan --report json failed");
    let pj: Value =
        serde_json::from_str(&fs::read_to_string(&plan_json_path).unwrap()).expect("valid JSON");
    assert!(pj.get("verdict").is_some());

    let pt_out = run_cli(&[
        "plan",
        zip_path.to_str().unwrap(),
        dest.to_str().unwrap(),
        "--report",
        plan_txt_path.to_str().unwrap(),
    ]);
    assert!(pt_out.status.success(), "plan --report txt failed");
    let pt = fs::read_to_string(&plan_txt_path).unwrap();
    assert!(pt.contains("PLAN") || pt.contains("Verdict") || pt.contains("Space"));

    // 3. verify: JSON & text reports
    let verify_json_path = work.path().join("reports/verify/verify.json");
    let verify_txt_path = work.path().join("reports/verify/verify.txt");
    let vj_out = run_cli(&[
        "verify",
        dest.to_str().unwrap(),
        "--report",
        verify_json_path.to_str().unwrap(),
    ]);
    assert!(vj_out.status.success(), "verify --report json failed");
    let vj: Value =
        serde_json::from_str(&fs::read_to_string(&verify_json_path).unwrap()).expect("valid JSON");
    assert_eq!(vj["failures_count"], 0);

    let vt_out = run_cli(&[
        "verify",
        dest.to_str().unwrap(),
        "--report",
        verify_txt_path.to_str().unwrap(),
    ]);
    assert!(vt_out.status.success(), "verify --report txt failed");
    let vt = fs::read_to_string(&verify_txt_path).unwrap();
    assert!(vt.contains("PASS"));

    // 4. Verify zero password leakage in exported check/plan reports for encrypted archive.
    if tool_available("7z") {
        let password = "ReportSecretPassword!42";
        let secret_src = work.path().join("s.txt");
        fs::write(&secret_src, b"classified").unwrap();
        let enc_zip = work.path().join("enc_report.zip");
        let st = Command::new("7z")
            .args([
                "a",
                "-tzip",
                &format!("-p{}", password),
                "-mem=ZipCrypto",
                enc_zip.to_str().unwrap(),
                secret_src.to_str().unwrap(),
            ])
            .stdout(Stdio::null())
            .status()
            .unwrap();
        assert!(st.success());

        let enc_check_rep = work.path().join("reports/enc/check.json");
        let enc_plan_rep = work.path().join("reports/enc/plan.json");
        let ec_out = run_cli_with_stdin(
            &[
                "check",
                enc_zip.to_str().unwrap(),
                work.path().to_str().unwrap(),
                "--password-stdin",
                "--report",
                enc_check_rep.to_str().unwrap(),
            ],
            &format!("{}\n", password),
        );
        assert!(ec_out.status.success(), "encrypted check --report failed");
        assert!(
            !fs::read_to_string(&enc_check_rep)
                .unwrap()
                .contains(password),
            "password leaked in check report"
        );

        let ep_out = run_cli_with_stdin(
            &[
                "plan",
                enc_zip.to_str().unwrap(),
                work.path().to_str().unwrap(),
                "--password-stdin",
                "--report",
                enc_plan_rep.to_str().unwrap(),
            ],
            &format!("{}\n", password),
        );
        assert!(ep_out.status.success(), "encrypted plan --report failed");
        assert!(
            !fs::read_to_string(&enc_plan_rep)
                .unwrap()
                .contains(password),
            "password leaked in plan report"
        );
    }
}
