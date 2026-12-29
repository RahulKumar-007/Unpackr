//! End-to-end integration test suite for RAR4/RAR5 archive inspection, extraction,
//! in-place entry reclamation, multi-volume handling, encryption fail-closed gates,
//! corruption/tamper detection, security hardening, and CLI subcommands.
//!
//! Fixtures are generated dynamically into a temporary directory via
//! `tests/generate_test_rar_archives.py` so tests remain self-contained and never
//! write binary fixtures into `tests/test_data/`.

#[cfg(feature = "rar")]
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
#[cfg(feature = "rar")]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(feature = "rar")]
use std::sync::Arc;
use std::sync::OnceLock;

#[cfg(feature = "rar")]
use serde_json::Value;
use tempfile::tempdir;

#[cfg(feature = "rar")]
use crc32fast::Hasher as Crc32Hasher;
use unpackr::archive::ArchiveInspector;
#[cfg(feature = "rar")]
use unpackr::archive::{ArchiveFormat, EntryState};
#[cfg(not(feature = "rar"))]
use unpackr::extraction::ExtractionError;
use unpackr::extraction::{CollisionPolicy, ExtractionEngine, ExtractionOptions};
#[cfg(feature = "rar")]
use unpackr::extraction::{ExtractionError, ResumeOptions};
#[cfg(feature = "rar")]
use unpackr::reclamation::{get_physical_allocated_bytes, supports_sparse_files};
#[cfg(feature = "rar")]
use unpackr::state::tracker::StateTracker;

struct FixtureSuite {
    dir: PathBuf,
    #[cfg(feature = "rar")]
    manifest: Value,
}

static FIXTURE_SUITE: OnceLock<Option<FixtureSuite>> = OnceLock::new();

#[cfg(unix)]
extern "C" fn cleanup_fixture_dir() {
    if let Some(Some(suite)) = FIXTURE_SUITE.get() {
        let _ = fs::remove_dir_all(&suite.dir);
    }
}

fn tool_available(name: &str) -> bool {
    Command::new("which")
        .arg(name)
        .output()
        .map(|out| out.status.success())
        .unwrap_or(false)
}

fn get_fixtures() -> Option<&'static FixtureSuite> {
    let suite_opt = FIXTURE_SUITE.get_or_init(|| {
        if !tool_available("rar") || !tool_available("unrar") || !tool_available("python3") {
            eprintln!("SKIPPING tests/rar_test.rs: requires `rar`, `unrar`, and `python3` on PATH");
            return None;
        }

        let dir = tempdir()
            .expect("failed to create temp dir for RAR fixtures")
            .keep();

        #[cfg(unix)]
        unsafe {
            libc::atexit(cleanup_fixture_dir);
        }

        let script = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("generate_test_rar_archives.py");
        let output = Command::new("python3")
            .arg(&script)
            .arg(&dir)
            .output()
            .expect("failed to execute tests/generate_test_rar_archives.py");
        assert!(
            output.status.success(),
            "Fixture generator failed (status={}):\nstdout:\n{}\nstderr:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );

        #[cfg(feature = "rar")]
        let manifest: Value = {
            let manifest_text = fs::read_to_string(dir.join("manifest.json"))
                .expect("failed to read manifest.json");
            serde_json::from_str(&manifest_text).expect("invalid fixture manifest.json")
        };

        Some(FixtureSuite {
            dir,
            #[cfg(feature = "rar")]
            manifest,
        })
    });

    suite_opt.as_ref()
}

fn fixture_path(suite: &FixtureSuite, name: &str) -> PathBuf {
    let p = suite.dir.join(name);
    assert!(p.exists(), "Expected generated fixture missing: {:?}", p);
    p
}

#[cfg(feature = "rar")]
fn file_sha256_hex(path: &Path) -> String {
    // Use python3 stdlib hashlib (already required by the fixture generator) so
    // we don't add a sha2 dev-dependency to Cargo.toml.
    let out = Command::new("python3")
        .args([
            "-c",
            "import hashlib, sys; print(hashlib.sha256(open(sys.argv[1],'rb').read()).hexdigest())",
        ])
        .arg(path)
        .output()
        .expect("failed to invoke python3 for SHA-256");
    assert!(
        out.status.success(),
        "SHA-256 helper failed on {:?}: {}",
        path,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

#[cfg(feature = "rar")]
fn file_crc32_hex(path: &Path) -> String {
    let data = fs::read(path).unwrap_or_else(|e| panic!("failed to read {:?}: {}", path, e));
    let mut hasher = Crc32Hasher::new();
    hasher.update(&data);
    format!("{:08x}", hasher.finalize())
}

#[cfg(feature = "rar")]
fn assert_extracted_matches_manifest(suite: &FixtureSuite, fixture_name: &str, dest: &Path) {
    let expected_entries = suite.manifest["fixtures"][fixture_name]["expected_entries"]
        .as_array()
        .unwrap_or_else(|| panic!("missing expected_entries for {}", fixture_name));

    let mut expected_files = BTreeSet::new();
    for entry in expected_entries {
        let rel = entry["path"].as_str().unwrap();
        let kind = entry["type"].as_str().unwrap();
        match kind {
            "directory" => {
                let dir_path = dest.join(rel.trim_end_matches('/'));
                assert!(
                    dir_path.is_dir(),
                    "Expected directory missing for {}: {:?}",
                    fixture_name,
                    dir_path
                );
            }
            "file" => {
                let file_path = dest.join(rel);
                let meta = fs::symlink_metadata(&file_path).unwrap_or_else(|e| {
                    panic!(
                        "Expected file missing for {} at {:?}: {}",
                        fixture_name, file_path, e
                    )
                });
                assert!(
                    meta.file_type().is_file(),
                    "Expected regular file for {} at {:?}",
                    fixture_name,
                    file_path
                );
                let expected_size = entry["size"].as_u64().unwrap();
                assert_eq!(
                    meta.len(),
                    expected_size,
                    "Size mismatch for {}:{}",
                    fixture_name,
                    rel
                );
                let expected_crc = entry["crc32"].as_str().unwrap();
                let actual_crc = file_crc32_hex(&file_path);
                assert_eq!(
                    actual_crc, expected_crc,
                    "CRC-32 mismatch for {}:{}",
                    fixture_name, rel
                );
                let expected_sha = entry["sha256"].as_str().unwrap();
                let actual_sha = file_sha256_hex(&file_path);
                assert_eq!(
                    actual_sha, expected_sha,
                    "SHA-256 mismatch for {}:{}",
                    fixture_name, rel
                );
                expected_files.insert(rel.to_string());
            }
            other => {
                panic!(
                    "Unexpected entry type '{}' in manifest for {}",
                    other, fixture_name
                );
            }
        }
    }

    // Also ensure no stray regular files (other than .unpackr/ metadata) were written.
    let mut actual_files = BTreeSet::new();
    for entry in walkdir::WalkDir::new(dest)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        let path = entry.path();
        let rel = path.strip_prefix(dest).unwrap();
        if rel.starts_with(".unpackr") {
            continue;
        }
        if entry.file_type().is_file() {
            let rel_posix = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            actual_files.insert(rel_posix);
        }
    }
    assert_eq!(
        actual_files, expected_files,
        "Extracted file set mismatch for {}",
        fixture_name
    );
}

#[cfg(feature = "rar")]
fn assert_no_temp_or_payload_files(dest: &Path) {
    if !dest.exists() {
        return;
    }
    for entry in walkdir::WalkDir::new(dest)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        let rel = entry.path().strip_prefix(dest).unwrap();
        if rel.starts_with(".unpackr") {
            continue;
        }
        if entry.file_type().is_file() || entry.file_type().is_symlink() {
            panic!(
                "Unexpected output file or temp artifact left behind at {:?}",
                entry.path()
            );
        }
    }
}

#[cfg(feature = "rar")]
fn default_extract_opts(dest: PathBuf) -> ExtractionOptions {
    ExtractionOptions {
        destination: dest,
        collision_policy: CollisionPolicy::Fail,
        enable_sparse: true,
        quiet: true,
        ..Default::default()
    }
}

// ---------------------------------------------------------------------------
// 1. Format detection & dispatch (+ disabled-feature test)
// ---------------------------------------------------------------------------

#[cfg(feature = "rar")]
#[test]
fn test_format_detection_and_dispatch() {
    let Some(suite) = get_fixtures() else { return };

    let stored = ArchiveInspector::inspect(&fixture_path(suite, "valid_stored.rar"))
        .expect("inspect valid_stored.rar");
    assert_eq!(stored.format, ArchiveFormat::Rar5);
    assert!(stored.format.is_rar());
    assert_eq!(stored.format.display_name(), "RAR5");
    assert_eq!(stored.format.default_extension(), "rar");

    let comp = ArchiveInspector::inspect(&fixture_path(suite, "valid_compressed.rar"))
        .expect("inspect valid_compressed.rar");
    assert_eq!(comp.format, ArchiveFormat::Rar5);

    let rar4 = ArchiveInspector::inspect(&fixture_path(suite, "synthetic_rar4_stored.rar"))
        .expect("inspect synthetic_rar4_stored.rar");
    assert_eq!(rar4.format, ArchiveFormat::Rar4);
    assert!(rar4.format.is_rar());
    assert_eq!(rar4.format.display_name(), "RAR4");

    // Magic sniffing overrides misleading `.zip` extension.
    let misnamed_path = fixture_path(suite, "misnamed_rar.zip");
    let misnamed = ArchiveInspector::inspect(&misnamed_path).expect("inspect misnamed_rar.zip");
    assert_eq!(misnamed.format, ArchiveFormat::Rar5);
    assert!(!misnamed.is_solid);
    assert!(misnamed.reclaim_supported);
    assert!(misnamed.stream_reclaim_supported);

    let dest = tempdir().unwrap();
    ExtractionEngine::extract(
        &misnamed_path,
        &default_extract_opts(dest.path().to_path_buf()),
    )
    .expect("extract misnamed_rar.zip via magic sniffing");
    assert_extracted_matches_manifest(suite, "misnamed_rar.zip", dest.path());

    // Corrupted header and truncated archives must fail cleanly.
    let bad_hdr_err = ArchiveInspector::inspect(&fixture_path(suite, "corrupted_header.rar"))
        .expect_err("corrupted_header.rar should fail inspection");
    assert!(
        !bad_hdr_err.to_string().is_empty(),
        "expected non-empty error for corrupted_header.rar"
    );

    let trunc_insp = ArchiveInspector::inspect(&fixture_path(suite, "truncated.rar"));
    match trunc_insp {
        Err(e) => assert!(!e.to_string().is_empty()),
        Ok(insp) => {
            assert!(
                !insp.reclaim_supported,
                "truncated.rar must never report reclaim_supported=true"
            );
        }
    }
}

#[cfg(not(feature = "rar"))]
#[test]
fn test_rar_disabled_feature_returns_clear_error() {
    let Some(suite) = get_fixtures() else { return };
    let path = fixture_path(suite, "valid_stored.rar");

    let insp_err = ArchiveInspector::inspect(&path)
        .expect_err("inspect should fail when built with --no-default-features");
    let msg = insp_err.to_string().to_ascii_lowercase();
    assert!(
        msg.contains("rar") && msg.contains("not enabled"),
        "unexpected inspect error without rar feature: {}",
        insp_err
    );

    let dest = tempdir().unwrap();
    let opts = ExtractionOptions {
        destination: dest.path().join("out"),
        collision_policy: CollisionPolicy::Fail,
        quiet: true,
        ..Default::default()
    };
    let ext_err = ExtractionEngine::extract(&path, &opts)
        .expect_err("extract should fail when built with --no-default-features");
    assert!(
        matches!(ext_err, ExtractionError::RarFeatureDisabled),
        "expected RarFeatureDisabled, got {:?}",
        ext_err
    );

    let bin = env!("CARGO_BIN_EXE_unpackr");
    let out = Command::new(bin)
        .args(["inspect", path.to_str().unwrap()])
        .output()
        .expect("run unpackr inspect");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr).to_ascii_lowercase();
    assert!(
        stderr.contains("rar") && stderr.contains("not enabled"),
        "unexpected CLI error without rar feature: {}",
        stderr
    );
}

// ---------------------------------------------------------------------------
// 2. RAR5 stored, compressed, BLAKE2sp, CRC-32, and sparse fidelity
// ---------------------------------------------------------------------------

#[cfg(feature = "rar")]
#[test]
fn test_rar5_stored_compressed_hashes_and_sparse_fidelity() {
    let Some(suite) = get_fixtures() else { return };

    // Stored: empty file, empty dir, nested dirs, UTF-8 filename & payload.
    {
        let dest = tempdir().unwrap();
        let summary = ExtractionEngine::extract(
            &fixture_path(suite, "valid_stored.rar"),
            &default_extract_opts(dest.path().to_path_buf()),
        )
        .expect("extract valid_stored.rar");
        assert_extracted_matches_manifest(suite, "valid_stored.rar", dest.path());
        assert!(summary.created_directories >= 1);
        let tracker = StateTracker::load_from_file(&summary.manifest_path).unwrap();
        assert!(tracker.verify_extracted_output().is_empty());
    }

    // Compressed (-m3 -s-): verify against both manifest.json and `unrar x` oracle.
    {
        let arc = fixture_path(suite, "valid_compressed.rar");
        let dest = tempdir().unwrap();
        let oracle_dir = tempdir().unwrap();

        let summary =
            ExtractionEngine::extract(&arc, &default_extract_opts(dest.path().to_path_buf()))
                .expect("extract valid_compressed.rar");
        assert_extracted_matches_manifest(suite, "valid_compressed.rar", dest.path());

        let unrar_out = Command::new("unrar")
            .args([
                "x",
                "-y",
                "-idq",
                arc.to_str().unwrap(),
                &format!("{}/", oracle_dir.path().display()),
            ])
            .output()
            .expect("run unrar x oracle");
        assert!(
            unrar_out.status.success(),
            "unrar oracle failed: {}",
            String::from_utf8_lossy(&unrar_out.stderr)
        );
        for rel in [
            "docs/report.txt",
            "data/mixed_semi_compressible.bin",
            "assets/random_192k.bin",
            "empty.dat",
        ] {
            assert_eq!(
                fs::read(dest.path().join(rel)).unwrap(),
                fs::read(oracle_dir.path().join(rel)).unwrap(),
                "byte mismatch vs unrar oracle on {}",
                rel
            );
        }

        let tracker = StateTracker::load_from_file(&summary.manifest_path).unwrap();
        assert!(tracker.verify_extracted_output().is_empty());
    }

    // BLAKE2sp (-htb) and CRC-32 (-htc).
    for fixture in ["valid_blake2sp.rar", "valid_crc32.rar"] {
        let arc = fixture_path(suite, fixture);
        let insp = ArchiveInspector::inspect(&arc).expect("inspect hash fixture");
        if fixture == "valid_blake2sp.rar" {
            assert!(
                insp.entries
                    .iter()
                    .any(|e| !e.is_dir && e.blake2sp.is_some()),
                "expected blake2sp metadata on valid_blake2sp.rar entries"
            );
        } else {
            assert!(
                insp.entries.iter().all(|e| e.is_dir || e.has_crc32),
                "expected has_crc32=true on valid_crc32.rar file entries"
            );
        }
        let dest = tempdir().unwrap();
        let summary =
            ExtractionEngine::extract(&arc, &default_extract_opts(dest.path().to_path_buf()))
                .unwrap_or_else(|e| panic!("extract {} failed: {}", fixture, e));
        assert_extracted_matches_manifest(suite, fixture, dest.path());
        let tracker = StateTracker::load_from_file(&summary.manifest_path).unwrap();
        assert!(tracker.verify_extracted_output().is_empty());
        for (name, rec) in &tracker.manifest.entries {
            if !rec.is_dir {
                assert!(
                    rec.blake3.is_some(),
                    "expected BLAKE3 digest persisted for {} in {}",
                    name,
                    fixture
                );
            }
        }
    }

    // Sparse file fidelity (`valid_sparse.rar`: 1 MiB file with large zero runs).
    {
        let arc = fixture_path(suite, "valid_sparse.rar");
        let dest = tempdir().unwrap();
        let summary =
            ExtractionEngine::extract(&arc, &default_extract_opts(dest.path().to_path_buf()))
                .expect("extract valid_sparse.rar");
        assert_extracted_matches_manifest(suite, "valid_sparse.rar", dest.path());
        let sparse_path = dest.path().join("disk/sparse_1m.img");
        let logical_size = fs::metadata(&sparse_path).unwrap().len();
        assert_eq!(logical_size, 1024 * 1024);
        assert!(
            summary.sparse_bytes_saved > 0,
            "expected SparseWriter to record saved zero-hole bytes"
        );
        if supports_sparse_files(dest.path()) == Some(true) {
            let phys = get_physical_allocated_bytes(&sparse_path).unwrap();
            assert!(
                phys < logical_size,
                "expected physical allocated bytes ({}) < logical size ({}) on sparse-capable FS",
                phys,
                logical_size
            );
        }
        let tracker = StateTracker::load_from_file(&summary.manifest_path).unwrap();
        assert!(tracker.verify_extracted_output().is_empty());
    }
}

// ---------------------------------------------------------------------------
// 3. RAR4 extraction & verification
// ---------------------------------------------------------------------------

#[cfg(feature = "rar")]
#[test]
fn test_rar4_stored_extraction_and_verification() {
    let Some(suite) = get_fixtures() else { return };
    let arc = fixture_path(suite, "synthetic_rar4_stored.rar");

    let insp = ArchiveInspector::inspect(&arc).expect("inspect synthetic_rar4_stored.rar");
    assert_eq!(insp.format, ArchiveFormat::Rar4);
    assert_eq!(insp.entries.len(), 2);

    let dest = tempdir().unwrap();
    let summary = ExtractionEngine::extract(&arc, &default_extract_opts(dest.path().to_path_buf()))
        .expect("extract synthetic_rar4_stored.rar");
    assert_eq!(summary.extracted_files, 2);
    assert_extracted_matches_manifest(suite, "synthetic_rar4_stored.rar", dest.path());

    let tracker = StateTracker::load_from_file(&summary.manifest_path).unwrap();
    let failures = tracker.verify_extracted_output();
    assert!(
        failures.is_empty(),
        "RAR4 verification failures: {:?}",
        failures
    );
}

// ---------------------------------------------------------------------------
// 4. Solid archive (`valid_solid.rar`)
// ---------------------------------------------------------------------------

#[cfg(feature = "rar")]
#[test]
fn test_solid_rar_guards_extract_and_resume() {
    let Some(suite) = get_fixtures() else { return };
    let src_arc = fixture_path(suite, "valid_solid.rar");

    let work = tempdir().unwrap();
    let copy_arc = work.path().join("valid_solid.rar");
    fs::copy(&src_arc, &copy_arc).unwrap();
    let orig_sha = file_sha256_hex(&copy_arc);

    // Inspect safety flags.
    let insp = ArchiveInspector::inspect(&copy_arc).expect("inspect valid_solid.rar");
    assert_eq!(insp.format, ArchiveFormat::Rar5);
    assert!(insp.is_solid);
    assert!(!insp.reclaim_supported);
    assert!(!insp.stream_reclaim_supported);
    assert!(insp.reclaim_blocked_reason.is_some());

    // CLI plan --json must never recommend reclaim or entry reordering.
    let bin = env!("CARGO_BIN_EXE_unpackr");
    let plan_dest = work.path().join("plan_dest");
    let plan_out = Command::new(bin)
        .args([
            "plan",
            copy_arc.to_str().unwrap(),
            plan_dest.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run unpackr plan --json on solid archive");
    assert!(
        plan_out.status.success(),
        "plan --json failed: {}",
        String::from_utf8_lossy(&plan_out.stderr)
    );
    let plan_json: Value = serde_json::from_slice(&plan_out.stdout).expect("invalid plan JSON");
    assert_eq!(plan_json["format"], "rar5");
    assert_eq!(plan_json["is_solid"], true);
    assert_eq!(plan_json["reclaim_supported"], false);
    assert_eq!(plan_json["stream_reclaim_supported"], false);
    if let Some(cmd) = plan_json["recommended_command"].as_str() {
        assert!(
            !cmd.contains("--reclaim-archive"),
            "solid plan recommended reclaim: {}",
            cmd
        );
        assert!(
            !cmd.contains("--stream-reclaim"),
            "solid plan recommended stream-reclaim: {}",
            cmd
        );
        assert!(
            !cmd.contains("smallest-first") && !cmd.contains("best-ratio"),
            "solid plan recommended reordering: {}",
            cmd
        );
    }

    // Both reclaim_archive and stream_reclaim must fail closed BEFORE creating dest files or touching archive.
    for stream in [false, true] {
        let reject_dest = work.path().join(if stream {
            "reject_stream"
        } else {
            "reject_reclaim"
        });
        let mut opts = default_extract_opts(reject_dest.clone());
        opts.reclaim_archive = true;
        opts.stream_reclaim = stream;
        let err = ExtractionEngine::extract(&copy_arc, &opts)
            .expect_err("solid reclaim must be rejected");
        assert!(
            matches!(
                err,
                ExtractionError::UnsupportedReclaim { .. }
                    | ExtractionError::UnsupportedStreamReclaim { .. }
            ),
            "unexpected error for solid reclaim (stream={}): {:?}",
            stream,
            err
        );
        assert!(
            !reject_dest.exists(),
            "destination dir should not be created on preflight reject"
        );
        assert_eq!(
            file_sha256_hex(&copy_arc),
            orig_sha,
            "solid archive was modified!"
        );
    }

    // Normal read-only extract succeeds & passes verification.
    let dest_full = work.path().join("full");
    let summary = ExtractionEngine::extract(&copy_arc, &default_extract_opts(dest_full.clone()))
        .expect("read-only extract valid_solid.rar");
    assert_extracted_matches_manifest(suite, "valid_solid.rar", &dest_full);
    let tracker = StateTracker::load_from_file(&summary.manifest_path).unwrap();
    assert!(tracker.verify_extracted_output().is_empty());

    // Interrupted solid extract + resume keeps LZ window in sync.
    let dest_resume = work.path().join("resume");
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_cb = Arc::clone(&cancel);
    let mut saw_progress = false;
    let res = ExtractionEngine::extract_with_progress_and_cancel(
        &copy_arc,
        &default_extract_opts(dest_resume.clone()),
        |p| {
            if p.current_entry_index >= 2 && p.bytes_extracted > 0 {
                saw_progress = true;
                cancel_cb.store(true, Ordering::Relaxed);
            }
        },
        Some(cancel),
    );
    assert!(
        saw_progress,
        "expected solid progress callback to fire mid-archive"
    );
    assert!(
        res.is_err(),
        "expected interrupted solid extract to return Err"
    );

    let manifest_path = dest_resume.join(".unpackr").join("manifest.json");
    let pre_resume = StateTracker::load_from_file(&manifest_path).unwrap();
    assert!(pre_resume.manifest.verified_count() >= 1);
    assert!(pre_resume.manifest.pending_count() >= 1);

    let resumed = ExtractionEngine::resume(
        dest_resume.to_str().unwrap(),
        &ResumeOptions {
            quiet: true,
            ..Default::default()
        },
    )
    .expect("resume interrupted solid RAR5");
    assert_eq!(resumed.total_entries, pre_resume.manifest.entries.len());
    assert_eq!(resumed.extracted_files, 5);
    assert_extracted_matches_manifest(suite, "valid_solid.rar", &dest_resume);
    let post_resume = StateTracker::load_from_file(&resumed.manifest_path).unwrap();
    assert!(post_resume.verify_extracted_output().is_empty());
    assert_eq!(file_sha256_hex(&copy_arc), orig_sha);
}

// ---------------------------------------------------------------------------
// 5. Non-solid in-place entry reclamation + pause/interrupt/resume
// ---------------------------------------------------------------------------

#[cfg(feature = "rar")]
#[test]
fn test_nonsolid_rar_reclaim_and_qo_rr_preservation() {
    let Some(suite) = get_fixtures() else { return };

    for fixture in [
        "valid_compressed.rar",
        "valid_with_qo_and_rr.rar",
        "valid_no_qo.rar",
    ] {
        let work = tempdir().unwrap();
        let copy_arc = work.path().join(fixture);
        fs::copy(fixture_path(suite, fixture), &copy_arc).unwrap();
        let orig_bytes = fs::read(&copy_arc).unwrap();
        let initial_phys = get_physical_allocated_bytes(&copy_arc).unwrap();

        let insp = ArchiveInspector::inspect(&copy_arc)
            .unwrap_or_else(|e| panic!("inspect {} failed: {}", fixture, e));
        assert!(!insp.is_solid, "{} should be non-solid", fixture);
        assert!(
            insp.reclaim_supported,
            "{} should allow entry reclaim",
            fixture
        );
        assert!(
            insp.stream_reclaim_supported,
            "{} (non-solid RAR5) should support per-block stream reclaim",
            fixture
        );

        // Entry-level in-place reclamation succeeds, preserves headers/QO/RR, verifies byte-for-byte.
        let dest = work.path().join("out");
        let mut opts = default_extract_opts(dest.clone());
        opts.reclaim_archive = true;
        let summary = ExtractionEngine::extract(&copy_arc, &opts)
            .unwrap_or_else(|e| panic!("reclaim extract {} failed: {}", fixture, e));
        assert!(!summary.archive_deleted);
        assert!(
            copy_arc.exists(),
            "{} should remain intact until deleted",
            fixture
        );
        assert_eq!(
            fs::metadata(&copy_arc).unwrap().len(),
            orig_bytes.len() as u64,
            "logical file size must not change on hole punch for {}",
            fixture
        );
        assert_extracted_matches_manifest(suite, fixture, &dest);

        let tracker = StateTracker::load_from_file(&summary.manifest_path).unwrap();
        assert!(
            tracker.verify_extracted_output().is_empty(),
            "verification failed after reclaim on {}",
            fixture
        );

        // Headers / QO / RR must remain intact and inspectable.
        let post_insp = ArchiveInspector::inspect(&copy_arc)
            .unwrap_or_else(|e| panic!("post-reclaim inspect {} failed: {}", fixture, e));
        assert_eq!(post_insp.entries.len(), insp.entries.len());

        if let Some(ceiling) = insp.reclaim_ceiling_offset {
            let post_bytes = fs::read(&copy_arc).unwrap();
            assert_eq!(
                &post_bytes[ceiling as usize..],
                &orig_bytes[ceiling as usize..],
                "tail metadata (QO/RR/ENDARC) past ceiling {} was altered in {}",
                ceiling,
                fixture
            );
        }

        if fixture == "valid_compressed.rar" && supports_sparse_files(&copy_arc) == Some(true) {
            let post_phys = get_physical_allocated_bytes(&copy_arc).unwrap();
            assert!(
                summary.reclaimed_archive_bytes > 0,
                "expected reclaimed_archive_bytes > 0 on valid_compressed.rar"
            );
            assert!(
                post_phys < initial_phys,
                "expected physical allocated bytes ({}) < initial ({}) after hole punching",
                post_phys,
                initial_phys
            );
        }
    }

    // Separate copy with stream_reclaim=true verifies real RAR5 per-block streaming reclamation.
    let stream_work = tempdir().unwrap();
    let stream_arc = stream_work.path().join("valid_compressed.rar");
    fs::copy(fixture_path(suite, "valid_compressed.rar"), &stream_arc).unwrap();
    let stream_orig = fs::read(&stream_arc).unwrap();
    let stream_insp = ArchiveInspector::inspect(&stream_arc).unwrap();
    assert!(stream_insp.stream_reclaim_supported);
    let stream_dest = stream_work.path().join("out_stream");
    let mut stream_opts = default_extract_opts(stream_dest.clone());
    stream_opts.reclaim_archive = true;
    stream_opts.stream_reclaim = true;
    stream_opts.stream_reclaim_interval_bytes = 64 * 1024;
    let stream_summary = ExtractionEngine::extract(&stream_arc, &stream_opts)
        .expect("RAR5 mid-entry stream_reclaim should succeed");
    assert_extracted_matches_manifest(suite, "valid_compressed.rar", &stream_dest);
    let stream_tracker = StateTracker::load_from_file(&stream_summary.manifest_path).unwrap();
    assert!(stream_tracker.verify_extracted_output().is_empty());
    let stream_post_insp = ArchiveInspector::inspect(&stream_arc)
        .expect("post-stream-reclaim inspect valid_compressed.rar");
    assert_eq!(stream_post_insp.entries.len(), stream_insp.entries.len());
    if let Some(ceiling) = stream_insp.reclaim_ceiling_offset {
        let post_bytes = fs::read(&stream_arc).unwrap();
        assert_eq!(
            &post_bytes[ceiling as usize..],
            &stream_orig[ceiling as usize..],
            "tail metadata past ceiling {} was altered during RAR5 stream reclaim",
            ceiling
        );
    }

    // Separate copy with delete_archive_after_verify=true deletes archive cleanly after verify.
    let work = tempdir().unwrap();
    let copy_arc = work.path().join("valid_compressed.rar");
    fs::copy(fixture_path(suite, "valid_compressed.rar"), &copy_arc).unwrap();
    let dest = work.path().join("out_del");
    let mut opts = default_extract_opts(dest.clone());
    opts.reclaim_archive = true;
    opts.delete_archive_after_verify = true;
    let summary =
        ExtractionEngine::extract(&copy_arc, &opts).expect("reclaim + delete_archive_after_verify");
    assert!(summary.archive_deleted);
    assert!(
        !copy_arc.exists(),
        "source archive should be deleted after verified extraction"
    );
    assert_extracted_matches_manifest(suite, "valid_compressed.rar", &dest);
}

#[cfg(feature = "rar")]
#[test]
fn test_nonsolid_rar_reclaim_interrupt_and_resume() {
    let Some(suite) = get_fixtures() else { return };
    let work = tempdir().unwrap();
    let copy_arc = work.path().join("valid_compressed.rar");
    fs::copy(fixture_path(suite, "valid_compressed.rar"), &copy_arc).unwrap();

    let dest = work.path().join("out");
    let mut opts = default_extract_opts(dest.clone());
    opts.reclaim_archive = true;

    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_cb = Arc::clone(&cancel);
    let mut saw_reclaim = false;
    let err = ExtractionEngine::extract_with_progress_and_cancel(
        &copy_arc,
        &opts,
        |p| {
            if p.reclaimed_archive_bytes > 0 {
                saw_reclaim = true;
                cancel_cb.store(true, Ordering::Relaxed);
            }
        },
        Some(cancel),
    );
    assert!(
        saw_reclaim,
        "expected at least one entry to be reclaimed before cancel"
    );
    assert!(err.is_err(), "expected cancellation error");

    let manifest_path = dest.join(".unpackr").join("manifest.json");
    let pre = StateTracker::load_from_file(&manifest_path).unwrap();
    assert!(
        pre.manifest.reclaimed_count() >= 1,
        "expected >=1 Reclaimed entry in manifest before resume"
    );
    assert!(
        pre.manifest.pending_count() >= 1,
        "expected >=1 Pending entry remaining before resume"
    );

    let resumed = ExtractionEngine::resume(
        dest.to_str().unwrap(),
        &ResumeOptions {
            reclaim_archive: true,
            quiet: true,
            ..Default::default()
        },
    )
    .expect("resume reclaimed non-solid RAR5");
    assert_eq!(resumed.total_entries, pre.manifest.entries.len());
    assert_extracted_matches_manifest(suite, "valid_compressed.rar", &dest);

    let post = StateTracker::load_from_file(&resumed.manifest_path).unwrap();
    assert!(post.verify_extracted_output().is_empty());
    assert!(
        post.manifest
            .entries
            .values()
            .all(|e| matches!(e.state, EntryState::Verified | EntryState::Reclaimed)),
        "all entries should be Verified or Reclaimed after resume"
    );
}

// ---------------------------------------------------------------------------
// 6. Multi-volume RAR5
// ---------------------------------------------------------------------------

#[cfg(feature = "rar")]
#[test]
fn test_multivolume_rar_guards_extract_and_delete() {
    let Some(suite) = get_fixtures() else { return };

    let work = tempdir().unwrap();
    let part_names = [
        "multivol.part1.rar",
        "multivol.part2.rar",
        "multivol.part3.rar",
        "multivol.part4.rar",
    ];
    let mut vol_paths = Vec::new();
    let mut orig_hashes = Vec::new();
    for name in part_names {
        let dst = work.path().join(name);
        fs::copy(fixture_path(suite, name), &dst).unwrap();
        orig_hashes.push(file_sha256_hex(&dst));
        vol_paths.push(dst);
    }

    let insp = ArchiveInspector::inspect(&vol_paths[0]).expect("inspect multivol.part1.rar");
    assert_eq!(insp.format, ArchiveFormat::Rar5);
    assert!(insp.is_multi_volume);
    assert!(!insp.has_overlapping_entries);
    assert_eq!(insp.volumes.len(), 4);
    assert!(!insp.reclaim_supported);
    assert!(!insp.stream_reclaim_supported);

    // Reclaim must fail closed without touching any volume or creating dest files.
    let reject_dest = work.path().join("reject");
    let mut bad_opts = default_extract_opts(reject_dest.clone());
    bad_opts.reclaim_archive = true;
    let err = ExtractionEngine::extract(&vol_paths[0], &bad_opts)
        .expect_err("multi-volume reclaim must be rejected");
    assert!(matches!(err, ExtractionError::UnsupportedReclaim { .. }));
    assert!(!reject_dest.exists());
    for (p, h) in vol_paths.iter().zip(orig_hashes.iter()) {
        assert_eq!(&file_sha256_hex(p), h, "volume {:?} was modified!", p);
    }

    // Read-only extract reconstructs payload across all 4 volumes.
    let dest = work.path().join("out");
    let summary = ExtractionEngine::extract(&vol_paths[0], &default_extract_opts(dest.clone()))
        .expect("read-only extract multi-volume RAR5");
    assert_extracted_matches_manifest(suite, "multivol.part1.rar", &dest);
    let tracker = StateTracker::load_from_file(&summary.manifest_path).unwrap();
    assert!(tracker.verify_extracted_output().is_empty());

    // delete_archive_after_verify deletes ALL 4 volumes cleanly.
    let dest_del = work.path().join("out_del");
    let mut del_opts = default_extract_opts(dest_del.clone());
    del_opts.delete_archive_after_verify = true;
    let del_summary = ExtractionEngine::extract(&vol_paths[0], &del_opts)
        .expect("multi-volume extract with delete_archive_after_verify");
    assert!(del_summary.archive_deleted);
    for p in &vol_paths {
        assert!(!p.exists(), "volume {:?} should have been deleted", p);
    }
    assert_extracted_matches_manifest(suite, "multivol.part1.rar", &dest_del);
}

// ---------------------------------------------------------------------------
// 7. Encryption fail-closed (`encrypted_data.rar`, `encrypted_headers.rar`)
//    and `--password` read-only extraction
// ---------------------------------------------------------------------------

#[cfg(feature = "rar")]
#[test]
fn test_encrypted_rar_fails_closed() {
    let Some(suite) = get_fixtures() else { return };

    for fixture in ["encrypted_data.rar", "encrypted_headers.rar"] {
        let work = tempdir().unwrap();
        let copy_arc = work.path().join(fixture);
        fs::copy(fixture_path(suite, fixture), &copy_arc).unwrap();
        let orig_sha = file_sha256_hex(&copy_arc);

        if fixture == "encrypted_headers.rar" {
            let insp_err = ArchiveInspector::inspect(&copy_arc)
                .expect_err("inspect encrypted_headers.rar without password must fail closed");
            let msg = insp_err.to_string().to_ascii_lowercase();
            assert!(
                msg.contains("encrypted headers") || msg.contains("-hp"),
                "unexpected encrypted_headers inspect error: {}",
                insp_err
            );
        } else {
            let insp = ArchiveInspector::inspect(&copy_arc)
                .unwrap_or_else(|e| panic!("inspect {} failed unexpectedly: {}", fixture, e));
            assert!(!insp.reclaim_supported, "{} must disable reclaim", fixture);
            assert!(!insp.has_encrypted_headers);
            assert!(insp.entries.iter().any(|e| e.is_encrypted()));
        }

        for reclaim in [false, true] {
            let dest = work.path().join(if reclaim { "out_rec" } else { "out_ro" });
            let mut opts = default_extract_opts(dest.clone());
            opts.reclaim_archive = reclaim;
            let err = match ExtractionEngine::extract(&copy_arc, &opts) {
                Err(e) => e,
                Ok(_) => panic!("{} (reclaim={}) must fail closed", fixture, reclaim),
            };
            let ok_variant = matches!(
                err,
                ExtractionError::EncryptedEntry { .. }
                    | ExtractionError::EncryptedHeaders { .. }
                    | ExtractionError::UnsupportedReclaim { .. }
            );
            assert!(
                ok_variant,
                "unexpected error for {} (reclaim={}): {:?}",
                fixture, reclaim, err
            );
            assert_no_temp_or_payload_files(&dest);
            assert_eq!(file_sha256_hex(&copy_arc), orig_sha);
        }
    }
}

#[cfg(feature = "rar")]
#[test]
fn test_encrypted_rar_with_password_cli_and_safety() {
    let Some(suite) = get_fixtures() else { return };
    let bin = env!("CARGO_BIN_EXE_unpackr");
    let password = "TestPass123";
    let wrong_password = "WrongPassword999";

    // Unit check: Debug output for ExtractionOptions / ResumeOptions redacts password.
    let mut dbg_opts = default_extract_opts(PathBuf::from("/tmp/out"));
    dbg_opts.password = Some(password.to_string());
    let dbg_str = format!("{:?}", dbg_opts);
    assert!(
        !dbg_str.contains(password),
        "Debug leaked password: {}",
        dbg_str
    );
    assert!(dbg_str.contains("<redacted>"));

    let dbg_resume = ResumeOptions {
        password: Some(password.to_string()),
        ..Default::default()
    };
    let dbg_resume_str = format!("{:?}", dbg_resume);
    assert!(
        !dbg_resume_str.contains(password),
        "ResumeOptions Debug leaked password: {}",
        dbg_resume_str
    );
    assert!(dbg_resume_str.contains("<redacted>"));

    for fixture in ["encrypted_data.rar", "encrypted_headers.rar"] {
        let work = tempdir().unwrap();
        let copy_arc = work.path().join(fixture);
        fs::copy(fixture_path(suite, fixture), &copy_arc).unwrap();
        let orig_sha = file_sha256_hex(&copy_arc);

        // 1. Wrong password fails cleanly, leaves no temp/payload files, does not echo password.
        let wrong_dest = work.path().join("wrong_out");
        let wrong_out = Command::new(bin)
            .args([
                "extract",
                copy_arc.to_str().unwrap(),
                wrong_dest.to_str().unwrap(),
                "--password",
                wrong_password,
            ])
            .output()
            .expect("run unpackr extract with wrong password");
        assert!(
            !wrong_out.status.success(),
            "{} must fail with wrong password",
            fixture
        );
        let wrong_stdout = String::from_utf8_lossy(&wrong_out.stdout);
        let wrong_stderr = String::from_utf8_lossy(&wrong_out.stderr);
        assert!(
            !wrong_stdout.contains(wrong_password) && !wrong_stderr.contains(wrong_password),
            "wrong password echoed in output for {}",
            fixture
        );
        assert_no_temp_or_payload_files(&wrong_dest);
        assert_eq!(file_sha256_hex(&copy_arc), orig_sha);

        // 2. inspect --password --json succeeds and reports reclaim_supported=false.
        let insp_out = Command::new(bin)
            .args([
                "inspect",
                copy_arc.to_str().unwrap(),
                "--password",
                password,
                "--json",
            ])
            .output()
            .expect("run unpackr inspect --password --json");
        assert!(
            insp_out.status.success(),
            "inspect --password failed on {}: {}",
            fixture,
            String::from_utf8_lossy(&insp_out.stderr)
        );
        let insp_stdout = String::from_utf8_lossy(&insp_out.stdout);
        assert!(
            !insp_stdout.contains(password),
            "password leaked in inspect JSON for {}",
            fixture
        );
        let insp_json: Value = serde_json::from_str(&insp_stdout).expect("invalid inspect JSON");
        assert_eq!(insp_json["reclaim_supported"], false);
        assert_eq!(insp_json["stream_reclaim_supported"], false);
        if fixture == "encrypted_headers.rar" {
            assert_eq!(insp_json["has_encrypted_headers"], true);
        }

        // 3. check --password --json returns StandardOk (can_extract=true, mode="standard").
        let check_dest = work.path().join("ok_out");
        let chk_out = Command::new(bin)
            .args([
                "check",
                copy_arc.to_str().unwrap(),
                check_dest.to_str().unwrap(),
                "--password",
                password,
                "--json",
            ])
            .output()
            .expect("run unpackr check --password --json");
        assert!(
            chk_out.status.success(),
            "check --password failed on {}: stdout={} stderr={}",
            fixture,
            String::from_utf8_lossy(&chk_out.stdout),
            String::from_utf8_lossy(&chk_out.stderr)
        );
        let chk_stdout = String::from_utf8_lossy(&chk_out.stdout);
        assert!(
            !chk_stdout.contains(password),
            "password leaked in check JSON"
        );
        let chk_json: Value = serde_json::from_str(&chk_stdout).expect("invalid check JSON");
        assert_eq!(chk_json["can_extract"], true);
        assert_eq!(chk_json["verdict"], "StandardOk");
        assert_eq!(chk_json["mode"], "standard");

        // 4. plan --password --json returns StandardOk with reclaim_supported=false.
        let plan_out = Command::new(bin)
            .args([
                "plan",
                copy_arc.to_str().unwrap(),
                check_dest.to_str().unwrap(),
                "--password",
                password,
                "--min-free-bytes",
                "0",
                "--json",
            ])
            .output()
            .expect("run unpackr plan --password --json");
        assert!(
            plan_out.status.success(),
            "plan --password failed on {}: {}",
            fixture,
            String::from_utf8_lossy(&plan_out.stderr)
        );
        let plan_stdout = String::from_utf8_lossy(&plan_out.stdout);
        assert!(
            !plan_stdout.contains(password),
            "password leaked in plan JSON"
        );
        let plan_json: Value = serde_json::from_str(&plan_stdout).expect("invalid plan JSON");
        assert_eq!(plan_json["verdict"], "StandardOk");
        assert_eq!(plan_json["reclaim_supported"], false);
        assert_eq!(plan_json["stream_reclaim_supported"], false);

        // 5. --password WITH --reclaim-archive must STILL fail closed without modifying archive.
        let rec_dest = work.path().join("reclaim_reject");
        let rec_out = Command::new(bin)
            .args([
                "extract",
                copy_arc.to_str().unwrap(),
                rec_dest.to_str().unwrap(),
                "--password",
                password,
                "--reclaim-archive",
                "-y",
            ])
            .output()
            .expect("run unpackr extract --password --reclaim-archive");
        assert!(
            !rec_out.status.success(),
            "{} must reject --reclaim-archive even with valid password",
            fixture
        );
        let rec_stderr = String::from_utf8_lossy(&rec_out.stderr);
        assert!(
            !rec_stderr.contains(password),
            "password leaked in reclaim error"
        );
        assert!(
            !rec_dest.exists(),
            "dest must not be created on reclaim rejection"
        );
        assert_eq!(file_sha256_hex(&copy_arc), orig_sha);

        // 6. extract --password succeeds byte-for-byte, manifest omits password, verify passes.
        let ext_out = Command::new(bin)
            .args([
                "extract",
                copy_arc.to_str().unwrap(),
                check_dest.to_str().unwrap(),
                "--password",
                password,
                "--json",
            ])
            .output()
            .expect("run unpackr extract --password --json");
        assert!(
            ext_out.status.success(),
            "extract --password failed on {}: {}",
            fixture,
            String::from_utf8_lossy(&ext_out.stderr)
        );
        let ext_stdout = String::from_utf8_lossy(&ext_out.stdout);
        assert!(
            !ext_stdout.contains(password),
            "password leaked in extract JSON"
        );
        assert_extracted_matches_manifest(suite, fixture, &check_dest);

        let manifest_text = fs::read_to_string(check_dest.join(".unpackr/manifest.json"))
            .expect("read extraction manifest.json");
        assert!(
            !manifest_text.contains(password),
            "password MUST NOT be written to manifest.json for {}",
            fixture
        );

        let verify_out = Command::new(bin)
            .args(["verify", check_dest.to_str().unwrap(), "--json"])
            .output()
            .expect("run unpackr verify --json");
        assert!(
            verify_out.status.success(),
            "verify failed on {}: {}",
            fixture,
            String::from_utf8_lossy(&verify_out.stderr)
        );
        let vj: Value = serde_json::from_slice(&verify_out.stdout).expect("invalid verify JSON");
        assert_eq!(vj["failures_count"], 0);
        assert_eq!(file_sha256_hex(&copy_arc), orig_sha);
    }
}

// ---------------------------------------------------------------------------
// 8. Corruption & tamper detection
// ---------------------------------------------------------------------------

#[cfg(feature = "rar")]
#[test]
fn test_corrupted_truncated_and_tamper_detection() {
    let Some(suite) = get_fixtures() else { return };

    for fixture in [
        "corrupted_payload.rar",
        "corrupted_header.rar",
        "truncated.rar",
    ] {
        let dest = tempdir().unwrap();
        let err = match ExtractionEngine::extract(
            &fixture_path(suite, fixture),
            &default_extract_opts(dest.path().to_path_buf()),
        ) {
            Err(e) => e,
            Ok(_) => panic!("{} must fail extraction", fixture),
        };
        assert!(!err.to_string().is_empty());

        // Ensure no partial `.unpackr.tmp` or `.tmp` artifacts remain.
        for entry in walkdir::WalkDir::new(dest.path())
            .into_iter()
            .filter_map(|e| e.ok())
        {
            let name = entry.file_name().to_string_lossy();
            assert!(
                !name.contains(".unpackr.tmp") && !name.ends_with(".tmp"),
                "leftover temp file {:?} after failing {}",
                entry.path(),
                fixture
            );
        }
    }

    // Tampering with an extracted file must be caught by `unpackr verify --json`.
    {
        let dest = tempdir().unwrap();
        ExtractionEngine::extract(
            &fixture_path(suite, "valid_compressed.rar"),
            &default_extract_opts(dest.path().to_path_buf()),
        )
        .expect("extract valid_compressed.rar for tamper test");

        let target = dest.path().join("docs/report.txt");
        let mut data = fs::read(&target).unwrap();
        data[0] ^= 0xFF;
        fs::write(&target, &data).unwrap();

        let bin = env!("CARGO_BIN_EXE_unpackr");
        let out = Command::new(bin)
            .args(["verify", dest.path().to_str().unwrap(), "--json"])
            .output()
            .expect("run unpackr verify --json");
        assert!(
            !out.status.success(),
            "verify must fail after tampering with extracted file"
        );
        let json: Value = serde_json::from_slice(&out.stdout).expect("invalid verify JSON");
        assert!(json["failures_count"].as_u64().unwrap() >= 1);
        let failures = json["failures"].as_array().unwrap();
        assert!(
            failures
                .iter()
                .any(|f| f["entry"].as_str() == Some("docs/report.txt")),
            "expected docs/report.txt in verify failures: {:?}",
            failures
        );
    }

    // Tampering with the source archive between interrupt and resume must be rejected.
    {
        let work = tempdir().unwrap();
        let copy_arc = work.path().join("valid_solid.rar");
        fs::copy(fixture_path(suite, "valid_solid.rar"), &copy_arc).unwrap();
        let dest = work.path().join("out");

        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_cb = Arc::clone(&cancel);
        let res = ExtractionEngine::extract_with_progress_and_cancel(
            &copy_arc,
            &default_extract_opts(dest.clone()),
            |p| {
                if p.current_entry_index >= 2 && p.bytes_extracted > 0 {
                    cancel_cb.store(true, Ordering::Relaxed);
                }
            },
            Some(cancel),
        );
        assert!(res.is_err());

        // Flip 1 byte in archive (same size) so identity check must catch it.
        let mut bytes = fs::read(&copy_arc).unwrap();
        let mid = bytes.len() / 2;
        bytes[mid] ^= 0x01;
        fs::write(&copy_arc, &bytes).unwrap();

        let resume_err = ExtractionEngine::resume(
            dest.to_str().unwrap(),
            &ResumeOptions {
                quiet: true,
                ..Default::default()
            },
        )
        .expect_err("resume must reject tampered source archive");
        let msg = resume_err.to_string().to_ascii_lowercase();
        assert!(
            msg.contains("identity")
                || msg.contains("validation failed")
                || msg.contains("mismatch"),
            "unexpected tampered-archive resume error: {}",
            resume_err
        );
    }
}

// ---------------------------------------------------------------------------
// 9. Security: path traversal, symlinks, and all 4 collision policies
// ---------------------------------------------------------------------------

#[cfg(feature = "rar")]
#[test]
fn test_rar_security_path_traversal_and_symlinks() {
    let Some(suite) = get_fixtures() else { return };

    // RAR Slip path traversal (`../../etc/passwd`).
    {
        let sandbox = tempdir().unwrap();
        let dest = sandbox.path().join("a").join("b").join("dest");
        fs::create_dir_all(&dest).unwrap();
        let sentinel_escape = sandbox.path().join("a").join("etc").join("passwd");

        let err = ExtractionEngine::extract(
            &fixture_path(suite, "synthetic_path_traversal_rar5.rar"),
            &default_extract_opts(dest.clone()),
        )
        .expect_err("path traversal entry must be blocked");
        assert!(
            matches!(err, ExtractionError::Security { .. }),
            "expected Security error for RAR Slip, got {:?}",
            err
        );
        assert!(
            !sentinel_escape.exists(),
            "RAR Slip wrote outside destination to {:?}",
            sentinel_escape
        );
        assert!(
            !sandbox.path().join("etc").join("passwd").exists(),
            "RAR Slip escaped sandbox!"
        );
    }

    // Escaping symlink (`escape_link -> ../../etc/passwd`) must be blocked.
    {
        let sandbox = tempdir().unwrap();
        let dest = sandbox.path().join("a").join("b").join("dest");
        fs::create_dir_all(&dest).unwrap();

        let err = ExtractionEngine::extract(
            &fixture_path(suite, "valid_symlink.rar"),
            &default_extract_opts(dest.clone()),
        )
        .expect_err("escaping symlink must be rejected");
        assert!(
            matches!(err, ExtractionError::Security { .. }),
            "expected Security error on escaping symlink, got {:?}",
            err
        );
        assert!(
            fs::symlink_metadata(dest.join("escape_link")).is_err(),
            "escaping symlink must never be created inside dest"
        );
        assert!(
            !sandbox.path().join("a").join("etc").join("passwd").exists(),
            "escaping symlink affected path outside dest"
        );
    }
}

#[cfg(feature = "rar")]
#[test]
fn test_rar_all_collision_policies() {
    let Some(suite) = get_fixtures() else { return };
    let arc = fixture_path(suite, "valid_stored.rar");

    // Grab expected plain.txt bytes via a clean extraction first.
    let ref_dest = tempdir().unwrap();
    ExtractionEngine::extract(&arc, &default_extract_opts(ref_dest.path().to_path_buf()))
        .expect("reference extract valid_stored.rar");
    let expected_plain = fs::read(ref_dest.path().join("plain.txt")).unwrap();
    let sentinel = b"PREEXISTING_SENTINEL_DATA";

    // Fail (Error)
    {
        let dest = tempdir().unwrap();
        fs::write(dest.path().join("plain.txt"), sentinel).unwrap();
        let mut opts = default_extract_opts(dest.path().to_path_buf());
        opts.collision_policy = CollisionPolicy::Fail;
        let err = ExtractionEngine::extract(&arc, &opts)
            .expect_err("CollisionPolicy::Fail must reject existing file");
        assert!(
            matches!(err, ExtractionError::DestinationCollision { .. }),
            "expected DestinationCollision, got {:?}",
            err
        );
        assert_eq!(fs::read(dest.path().join("plain.txt")).unwrap(), sentinel);
    }

    // Skip
    {
        let dest = tempdir().unwrap();
        fs::write(dest.path().join("plain.txt"), sentinel).unwrap();
        let mut opts = default_extract_opts(dest.path().to_path_buf());
        opts.collision_policy = CollisionPolicy::Skip;
        let summary = ExtractionEngine::extract(&arc, &opts).expect("CollisionPolicy::Skip");
        assert!(summary.skipped_files >= 1);
        assert_eq!(fs::read(dest.path().join("plain.txt")).unwrap(), sentinel);
    }

    // Overwrite
    {
        let dest = tempdir().unwrap();
        fs::write(dest.path().join("plain.txt"), sentinel).unwrap();
        let mut opts = default_extract_opts(dest.path().to_path_buf());
        opts.collision_policy = CollisionPolicy::Overwrite;
        ExtractionEngine::extract(&arc, &opts).expect("CollisionPolicy::Overwrite");
        assert_eq!(
            fs::read(dest.path().join("plain.txt")).unwrap(),
            expected_plain
        );
    }

    // Rename
    {
        let dest = tempdir().unwrap();
        fs::write(dest.path().join("plain.txt"), sentinel).unwrap();
        let mut opts = default_extract_opts(dest.path().to_path_buf());
        opts.collision_policy = CollisionPolicy::Rename;
        ExtractionEngine::extract(&arc, &opts).expect("CollisionPolicy::Rename");
        assert_eq!(fs::read(dest.path().join("plain.txt")).unwrap(), sentinel);
        assert_eq!(
            fs::read(dest.path().join("plain.1.txt")).unwrap(),
            expected_plain
        );
    }
}

// ---------------------------------------------------------------------------
// 10. End-to-end CLI binary tests
// ---------------------------------------------------------------------------

#[cfg(feature = "rar")]
#[test]
fn test_cli_end_to_end_rar_commands() {
    let Some(suite) = get_fixtures() else { return };
    let bin = env!("CARGO_BIN_EXE_unpackr");
    let comp = fixture_path(suite, "valid_compressed.rar");
    let solid = fixture_path(suite, "valid_solid.rar");
    let rar4 = fixture_path(suite, "synthetic_rar4_stored.rar");
    let misnamed = fixture_path(suite, "misnamed_rar.zip");

    // inspect --json across RAR5, RAR4, and misnamed .zip.
    for (path, expected_fmt) in [(&comp, "rar5"), (&rar4, "rar4"), (&misnamed, "rar5")] {
        let out = Command::new(bin)
            .args(["inspect", path.to_str().unwrap(), "--json"])
            .output()
            .expect("run unpackr inspect --json");
        assert!(
            out.status.success(),
            "inspect --json failed on {:?}: {}",
            path,
            String::from_utf8_lossy(&out.stderr)
        );
        let json: Value = serde_json::from_slice(&out.stdout).expect("invalid inspect JSON");
        assert_eq!(json["format"], expected_fmt);
        assert!(json["entries"].is_array());
        if path == &comp {
            assert_eq!(json["is_solid"], false);
            assert_eq!(json["reclaim_supported"], true);
            assert_eq!(json["stream_reclaim_supported"], true);
        }
    }

    // plan --json (solid & non-solid).
    let work = tempdir().unwrap();
    let plan_solid = Command::new(bin)
        .args([
            "plan",
            solid.to_str().unwrap(),
            work.path().join("p_solid").to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run plan solid");
    assert!(plan_solid.status.success());
    let ps: Value = serde_json::from_slice(&plan_solid.stdout).unwrap();
    assert_eq!(ps["format"], "rar5");
    assert_eq!(ps["is_solid"], true);
    assert_eq!(ps["reclaim_supported"], false);
    assert_eq!(ps["stream_reclaim_supported"], false);
    if let Some(cmd) = ps["recommended_command"].as_str() {
        assert!(!cmd.contains("--reclaim-archive"));
        assert!(!cmd.contains("--stream-reclaim"));
        assert!(!cmd.contains("smallest-first") && !cmd.contains("best-ratio"));
    }

    let plan_ns = Command::new(bin)
        .args([
            "plan",
            comp.to_str().unwrap(),
            work.path().join("p_ns").to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run plan non-solid");
    assert!(plan_ns.status.success());
    let pn: Value = serde_json::from_slice(&plan_ns.stdout).unwrap();
    assert_eq!(pn["format"], "rar5");
    assert_eq!(pn["is_solid"], false);
    assert_eq!(pn["reclaim_supported"], true);
    assert_eq!(pn["stream_reclaim_supported"], true);
    if let Some(cmd) = pn["recommended_command"].as_str() {
        assert!(!cmd.contains("--stream-reclaim"));
    }

    // extract --progress-json.
    let ext_dest = work.path().join("cli_extract");
    let ext_out = Command::new(bin)
        .args([
            "extract",
            comp.to_str().unwrap(),
            ext_dest.to_str().unwrap(),
            "--progress-json",
        ])
        .output()
        .expect("run extract --progress-json");
    assert!(
        ext_out.status.success(),
        "extract --progress-json failed: {}",
        String::from_utf8_lossy(&ext_out.stderr)
    );
    let stdout_str = String::from_utf8_lossy(&ext_out.stdout);
    let lines: Vec<&str> = stdout_str
        .lines()
        .filter(|l| !l.trim().is_empty())
        .collect();
    assert!(!lines.is_empty(), "expected JSONL progress lines on stdout");
    let mut saw_event = false;
    for line in &lines {
        let v: Value = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("invalid JSONL line '{}': {}", line, e));
        if v.get("event").is_some() || v.get("phase").is_some() || v.get("job_id").is_some() {
            saw_event = true;
        }
    }
    assert!(saw_event, "expected at least one structured JSONL event");
    assert_extracted_matches_manifest(suite, "valid_compressed.rar", &ext_dest);

    // status (human & --json).
    let status_txt = Command::new(bin)
        .args(["status", ext_dest.to_str().unwrap()])
        .output()
        .expect("run status");
    assert!(status_txt.status.success());
    assert!(
        String::from_utf8_lossy(&status_txt.stdout).contains("RAR5"),
        "expected RAR5 format label in status output"
    );

    let status_json_out = Command::new(bin)
        .args(["status", ext_dest.to_str().unwrap(), "--json"])
        .output()
        .expect("run status --json");
    assert!(status_json_out.status.success());
    let sj: Value = serde_json::from_slice(&status_json_out.stdout).unwrap();
    assert_eq!(sj["archive"]["format"], "rar5");

    // verify --json.
    let verify_out = Command::new(bin)
        .args(["verify", ext_dest.to_str().unwrap(), "--json"])
        .output()
        .expect("run verify --json");
    assert!(
        verify_out.status.success(),
        "verify --json failed: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
    let vj: Value = serde_json::from_slice(&verify_out.stdout).unwrap();
    assert_eq!(vj["format"], "rar5");
    assert_eq!(vj["failures_count"], 0);
    assert!(vj["crc32_verified_entries"].as_u64().unwrap() > 0);
    assert!(vj["blake3_verified_entries"].as_u64().unwrap() > 0);

    // bench --json on solid (reclaim skipped cleanly) & non-solid (.rar copy reclaimed safely).
    #[cfg(feature = "bench")]
    {
        let comp_sha_before = file_sha256_hex(&comp);

        let bench_solid = Command::new(bin)
            .args(["bench", solid.to_str().unwrap(), "--json"])
            .output()
            .expect("run bench solid");
        assert!(
            bench_solid.status.success(),
            "bench solid failed: {}",
            String::from_utf8_lossy(&bench_solid.stderr)
        );
        let bs: Value = serde_json::from_slice(&bench_solid.stdout).unwrap();
        assert_eq!(bs["reclaim_supported"], false);
        assert!(bs["reclaim_skipped_reason"].is_string());
        assert_eq!(bs["integrity_verified"], true);

        let bench_comp = Command::new(bin)
            .args(["bench", comp.to_str().unwrap(), "--json"])
            .output()
            .expect("run bench non-solid");
        assert!(
            bench_comp.status.success(),
            "bench non-solid failed: {}",
            String::from_utf8_lossy(&bench_comp.stderr)
        );
        let bc: Value = serde_json::from_slice(&bench_comp.stdout).unwrap();
        assert_eq!(bc["reclaim_supported"], true);
        assert!(bc["reclaim_skipped_reason"].is_null());
        assert_eq!(bc["integrity_verified"], true);
        assert_eq!(
            file_sha256_hex(&comp),
            comp_sha_before,
            "bench must never mutate original archive"
        );
    }
}

#[cfg(all(feature = "rar", unix))]
#[test]
fn test_rar5_safe_symlinks_verify_and_tamper_detection() {
    if !tool_available("rar") {
        return;
    }
    let bin = env!("CARGO_BIN_EXE_unpackr");
    let work = tempdir().unwrap();
    let src = work.path().join("src");
    fs::create_dir_all(src.join("nested")).unwrap();
    fs::write(src.join("target.txt"), b"safe symlink target payload\n").unwrap();
    std::os::unix::fs::symlink("target.txt", src.join("safe_link.txt")).unwrap();
    std::os::unix::fs::symlink("../target.txt", src.join("nested/up_link.txt")).unwrap();

    let arc = work.path().join("safe_symlinks.rar");
    let rar_out = Command::new("rar")
        .current_dir(&src)
        .args([
            "a",
            "-ma5",
            "-s-",
            "-ol",
            arc.to_str().unwrap(),
            "target.txt",
            "safe_link.txt",
            "nested",
        ])
        .output()
        .expect("invoke rar to create safe symlink archive");
    assert!(
        rar_out.status.success(),
        "rar failed: stdout={} stderr={}",
        String::from_utf8_lossy(&rar_out.stdout),
        String::from_utf8_lossy(&rar_out.stderr)
    );

    let insp = ArchiveInspector::inspect(&arc).expect("inspect safe_symlinks.rar");
    assert!(insp.reclaim_supported);
    let safe_e = insp
        .entries
        .iter()
        .find(|e| e.name == "safe_link.txt")
        .unwrap();
    let up_e = insp
        .entries
        .iter()
        .find(|e| e.name == "nested/up_link.txt")
        .unwrap();
    for link_e in [safe_e, up_e] {
        assert!(link_e.is_symlink);
        assert!(!link_e.reclaimable);
        assert!(
            !link_e.has_crc32,
            "redirection symlink '{}' with no payload should not claim CRC-32",
            link_e.name
        );
    }

    let dest = work.path().join("out");
    let ext_out = Command::new(bin)
        .args(["extract", arc.to_str().unwrap(), dest.to_str().unwrap()])
        .output()
        .expect("run unpackr extract on safe_symlinks.rar");
    assert!(
        ext_out.status.success(),
        "extract failed: {}",
        String::from_utf8_lossy(&ext_out.stderr)
    );

    let verify_ok = Command::new(bin)
        .args(["verify", dest.to_str().unwrap(), "--json"])
        .output()
        .expect("run unpackr verify --json");
    assert!(
        verify_ok.status.success(),
        "verify --json failed: stdout={} stderr={}",
        String::from_utf8_lossy(&verify_ok.stdout),
        String::from_utf8_lossy(&verify_ok.stderr)
    );
    let vj: Value = serde_json::from_slice(&verify_ok.stdout).unwrap();
    assert_eq!(vj["failures_count"], 0);
    assert_eq!(vj["total_verified_entries"], 4);
    assert_eq!(vj["crc32_verified_entries"], 1);
    assert_eq!(vj["blake3_verified_entries"], 1);

    // Retarget safe_link.txt and confirm verify --json catches tampering.
    let link_path = dest.join("safe_link.txt");
    fs::remove_file(&link_path).unwrap();
    std::os::unix::fs::symlink("../../etc/passwd", &link_path).unwrap();

    let verify_tampered = Command::new(bin)
        .args(["verify", dest.to_str().unwrap(), "--json"])
        .output()
        .expect("run unpackr verify --json after retargeting symlink");
    assert!(
        !verify_tampered.status.success(),
        "verify --json must fail when symlink target is tampered"
    );
    let vt: Value = serde_json::from_slice(&verify_tampered.stdout).unwrap();
    assert_eq!(vt["failures_count"], 1);
    let reason = vt["failures"][0]["reason"].as_str().unwrap_or("");
    assert!(
        reason.contains("Symlink target mismatch"),
        "unexpected tamper failure reason: {}",
        reason
    );
}

#[cfg(feature = "rar")]
#[test]
fn test_rar5_truncated_on_block_boundary_without_endarc_fails_closed() {
    let Some(suite) = get_fixtures() else { return };
    let src = fixture_path(suite, "valid_no_qo.rar");
    let insp = ArchiveInspector::inspect(&src).expect("inspect valid_no_qo.rar");
    assert!(
        insp.reclaim_supported,
        "valid_no_qo.rar should be reclaimable when ENDARC is present"
    );

    let cut = insp.central_directory_offset as usize;
    let raw = fs::read(&src).unwrap();
    assert!(cut > 0 && cut < raw.len());

    let work = tempdir().unwrap();
    let trunc = work.path().join("no_endarc.rar");
    fs::write(&trunc, &raw[..cut]).unwrap();

    match ArchiveInspector::inspect(&trunc) {
        Err(_) => {}
        Ok(trunc_insp) => {
            assert!(
                !trunc_insp.reclaim_supported,
                "RAR5 archive truncated on block boundary without ENDARC must fail closed"
            );
            assert!(trunc_insp.entries.iter().all(|e| !e.reclaimable));
        }
    }
}
