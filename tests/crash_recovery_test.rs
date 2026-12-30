use std::fs::{self, File};
use std::io::Write;
use std::process::Command;
use std::time::Duration;
use tempfile::tempdir;
use unpackr::archive::EntryState;
use unpackr::extraction::{CollisionPolicy, ExtractionEngine, ExtractionOptions, ResumeOptions};
use unpackr::state::tracker::StateTracker;
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

fn create_sample_archive(path: &std::path::Path, count: usize) {
    let file = File::create(path).unwrap();
    let mut zip = ZipWriter::new(file);

    for i in 0..count {
        let name = format!("file_{:03}.txt", i);
        zip.start_file(&name, SimpleFileOptions::default()).unwrap();
        let content = format!(
            "Payload data for entry {} with repetitive string padding ...\n",
            i
        )
        .repeat(100);
        zip.write_all(content.as_bytes()).unwrap();
    }

    zip.finish().unwrap();
}

#[test]
fn test_crash_recovery_cleans_orphaned_tmp_and_resumes() {
    let dest_dir = tempdir().unwrap();
    let zip_dir = tempdir().unwrap();
    let archive_path = zip_dir.path().join("sample.zip");
    create_sample_archive(&archive_path, 3);

    // Initial extraction of entry 0 only by setting up a manifest
    let options = ExtractionOptions {
        destination: dest_dir.path().to_path_buf(),
        collision_policy: CollisionPolicy::Fail,
        enable_sparse: true,
        max_compression_ratio: 100.0,
        reclaim_archive: false,
        state_dir: None,
        verbose: false,
        quiet: false,
        ..Default::default()
    };

    // Run extraction once to create base manifest
    ExtractionEngine::extract(&archive_path, &options).unwrap();

    let manifest_path = dest_dir.path().join(".unpackr/manifest.json");
    let mut tracker = StateTracker::load_from_file(&manifest_path).unwrap();

    // Simulate crash on file_001.txt:
    // 1. Leave an orphaned temporary file in destination
    let orphaned_tmp = dest_dir.path().join(".file_001.txt.unpackr_tmp_1");
    fs::write(&orphaned_tmp, b"partial broken decompressed stream bytes").unwrap();
    assert!(orphaned_tmp.exists());

    // 2. Modify file_001.txt and file_002.txt state in manifest to simulate in-flight crash
    if let Some(record) = tracker.manifest.entries.get_mut("file_001.txt") {
        record.state = EntryState::Extracting;
        record.output_path = None;
    }
    if let Some(record) = tracker.manifest.entries.get_mut("file_002.txt") {
        record.state = EntryState::Pending;
        record.output_path = None;
    }
    // Remove the actual extracted file_001.txt and file_002.txt to simulate they weren't finalized
    let _ = fs::remove_file(dest_dir.path().join("file_001.txt"));
    let _ = fs::remove_file(dest_dir.path().join("file_002.txt"));
    tracker.manifest.save_atomic(&manifest_path).unwrap();

    // 3. Run Resume
    let resume_opts = ResumeOptions {
        destination_override: None,
        archive_override: None,
        retry_failed: true,
        verify_existing: true,
        collision_policy: None,
        enable_sparse: true,
        max_compression_ratio: 100.0,
        reclaim_archive: false,
        verbose: true,
        quiet: false,
        ..Default::default()
    };

    let summary = ExtractionEngine::resume(dest_dir.path().to_str().unwrap(), &resume_opts)
        .expect("Resume failed");

    // 4. Verify orphaned temporary file was cleaned up
    assert!(
        !orphaned_tmp.exists(),
        "Orphaned tmp file should have been removed"
    );

    // 5. Verify all files are extracted and correct
    assert_eq!(summary.total_entries, 3);
    for i in 0..3 {
        let fpath = dest_dir.path().join(format!("file_{:03}.txt", i));
        assert!(fpath.exists());
    }

    // 6. Verify integrity check passes 100%
    let updated_tracker = StateTracker::load_from_file(&manifest_path).unwrap();
    let failures = updated_tracker.verify_extracted_output();
    assert!(
        failures.is_empty(),
        "Integrity failures on resume: {:?}",
        failures
    );
    assert_eq!(updated_tracker.manifest.verified_count(), 3);
}

#[test]
fn test_crash_recovery_recovers_already_written_file() {
    let dest_dir = tempdir().unwrap();
    let zip_dir = tempdir().unwrap();
    let archive_path = zip_dir.path().join("sample.zip");
    create_sample_archive(&archive_path, 2);

    let options = ExtractionOptions {
        destination: dest_dir.path().to_path_buf(),
        collision_policy: CollisionPolicy::Fail,
        enable_sparse: true,
        max_compression_ratio: 100.0,
        reclaim_archive: false,
        state_dir: None,
        verbose: false,
        quiet: false,
        ..Default::default()
    };

    // Extract all
    ExtractionEngine::extract(&archive_path, &options).unwrap();
    let manifest_path = dest_dir.path().join(".unpackr/manifest.json");

    // Modify manifest so file_001.txt is marked 'Extracting' even though file exists on disk with correct CRC
    let mut tracker = StateTracker::load_from_file(&manifest_path).unwrap();
    if let Some(record) = tracker.manifest.entries.get_mut("file_001.txt") {
        record.state = EntryState::Extracting;
    }
    tracker.manifest.save_atomic(&manifest_path).unwrap();

    // Call reconcile_and_clean
    let mut tracker2 = StateTracker::load_from_file(&manifest_path).unwrap();
    let rec_summary = tracker2.reconcile_and_clean(false, false).unwrap();

    // It should have recovered file_001.txt as Verified without re-extracting!
    assert_eq!(rec_summary.recovered_verified_entries, 1);
    assert_eq!(tracker2.manifest.verified_count(), 2);
}

#[test]
fn test_resume_rejects_tampered_source_archive() {
    let dest_dir = tempdir().unwrap();
    let zip_dir = tempdir().unwrap();
    let archive_path = zip_dir.path().join("sample.zip");
    create_sample_archive(&archive_path, 2);

    let options = ExtractionOptions {
        destination: dest_dir.path().to_path_buf(),
        collision_policy: CollisionPolicy::Fail,
        enable_sparse: true,
        max_compression_ratio: 100.0,
        reclaim_archive: false,
        state_dir: None,
        verbose: false,
        quiet: false,
        ..Default::default()
    };

    ExtractionEngine::extract(&archive_path, &options).unwrap();

    // Tamper with archive
    {
        let mut file = fs::OpenOptions::new()
            .append(true)
            .open(&archive_path)
            .unwrap();
        file.write_all(b"tampering corrupt bytes appended to zip")
            .unwrap();
    }

    let resume_opts = ResumeOptions::default();
    let result = ExtractionEngine::resume(dest_dir.path().to_str().unwrap(), &resume_opts);

    assert!(result.is_err());
    let err_msg = result.unwrap_err().to_string();
    assert!(
        err_msg.contains("validation failed on resume") || err_msg.contains("identity mismatch")
    );
}

#[test]
fn test_resume_detects_and_reextracts_deleted_verified_file() {
    let dest_dir = tempdir().unwrap();
    let zip_dir = tempdir().unwrap();
    let archive_path = zip_dir.path().join("sample.zip");
    create_sample_archive(&archive_path, 3);

    let options = ExtractionOptions {
        destination: dest_dir.path().to_path_buf(),
        collision_policy: CollisionPolicy::Fail,
        enable_sparse: true,
        max_compression_ratio: 100.0,
        reclaim_archive: false,
        state_dir: None,
        verbose: false,
        quiet: false,
        ..Default::default()
    };

    ExtractionEngine::extract(&archive_path, &options).unwrap();

    // Delete file_001.txt from disk
    let deleted_file = dest_dir.path().join("file_001.txt");
    fs::remove_file(&deleted_file).unwrap();
    assert!(!deleted_file.exists());

    // Resume
    let resume_opts = ResumeOptions::default();
    let summary =
        ExtractionEngine::resume(dest_dir.path().to_str().unwrap(), &resume_opts).unwrap();

    // file_001.txt was detected missing, reset to Pending, and re-extracted!
    assert!(deleted_file.exists());
    assert_eq!(summary.extracted_files, 3);

    let manifest_path = dest_dir.path().join(".unpackr/manifest.json");
    let tracker = StateTracker::load_from_file(&manifest_path).unwrap();
    assert!(tracker.verify_extracted_output().is_empty());
}

#[test]
fn test_sigkill_child_process_recovery() {
    let dest_dir = tempdir().unwrap();
    let zip_dir = tempdir().unwrap();
    let archive_path = zip_dir.path().join("large_sample.zip");
    create_sample_archive(&archive_path, 40);

    let bin_path = env!("CARGO_BIN_EXE_unpackr");

    // Spawn extraction child process
    let mut child = Command::new(bin_path)
        .args([
            "extract",
            archive_path.to_str().unwrap(),
            dest_dir.path().to_str().unwrap(),
        ])
        .spawn()
        .expect("Failed to spawn unpackr child process");

    // Poll until manifest file is created
    let manifest_path = dest_dir.path().join(".unpackr/manifest.json");
    let start = std::time::Instant::now();
    while !manifest_path.exists() && start.elapsed() < Duration::from_secs(3) {
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(
        manifest_path.exists(),
        "Manifest was not created in time by child process"
    );

    // Sleep 5ms so it is actively decompressing entries
    std::thread::sleep(Duration::from_millis(5));

    // Hard-kill child process mid-stream (SIGKILL on Unix, TerminateProcess on Windows)
    #[cfg(unix)]
    unsafe {
        libc::kill(child.id() as i32, libc::SIGKILL);
    }
    #[cfg(not(unix))]
    {
        let _ = child.kill();
    }
    let _ = child.wait();

    // Verify manifest exists and is valid JSON (atomic rename prevented corruption)
    assert!(manifest_path.exists());
    let manifest_content = fs::read_to_string(&manifest_path).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&manifest_content)
        .expect("Manifest must be valid JSON even after SIGKILL");
    assert_eq!(parsed["version"], 1);

    // Now resume extraction using CLI
    let resume_output = Command::new(bin_path)
        .args(["resume", dest_dir.path().to_str().unwrap()])
        .output()
        .expect("Failed to execute unpackr resume");

    assert!(
        resume_output.status.success(),
        "Resume failed: {}",
        String::from_utf8_lossy(&resume_output.stderr)
    );

    // Verify all 40 files are extracted
    for i in 0..40 {
        let fpath = dest_dir.path().join(format!("file_{:03}.txt", i));
        assert!(
            fpath.exists(),
            "File {:?} was not extracted after resume",
            fpath
        );
    }

    // Run unpackr verify
    let verify_output = Command::new(bin_path)
        .args(["verify", dest_dir.path().to_str().unwrap()])
        .output()
        .expect("Failed to execute unpackr verify");

    assert!(verify_output.status.success());
    let verify_str = String::from_utf8_lossy(&verify_output.stdout);
    assert!(verify_str.contains("Integrity Status:     PASS"));
}

#[test]
fn test_cli_cancel_command() {
    let dest_dir = tempdir().unwrap();
    let zip_dir = tempdir().unwrap();
    let archive_path = zip_dir.path().join("cancel_sample.zip");
    create_sample_archive(&archive_path, 3);

    let bin_path = env!("CARGO_BIN_EXE_unpackr");

    // 1. Run extraction
    let extract_output = Command::new(bin_path)
        .args([
            "extract",
            archive_path.to_str().unwrap(),
            dest_dir.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(extract_output.status.success());

    // 2. Run cancel without --clean
    let cancel_output = Command::new(bin_path)
        .args(["cancel", dest_dir.path().to_str().unwrap()])
        .output()
        .unwrap();
    assert!(cancel_output.status.success());
    let cancel_str = String::from_utf8_lossy(&cancel_output.stdout);
    assert!(cancel_str.contains("UNPACKR JOB CANCELLED"));

    // 3. Run cancel with --clean
    let cancel_clean_output = Command::new(bin_path)
        .args(["cancel", dest_dir.path().to_str().unwrap(), "--clean"])
        .output()
        .unwrap();
    assert!(cancel_clean_output.status.success());

    // State directory .unpackr should be removed
    let manifest_path = dest_dir.path().join(".unpackr");
    assert!(!manifest_path.exists());
}

#[cfg(feature = "rar")]
mod rar_crash_recovery_tests {
    use super::*;
    use std::path::Path;

    fn rar_binary_available() -> bool {
        Command::new("rar")
            .arg("-?")
            .output()
            .map(|_| true)
            .unwrap_or(false)
    }

    fn deterministic_payload(seed: u8, len: usize) -> Vec<u8> {
        let mut buf = Vec::with_capacity(len);
        let mut state: u32 = 0x9E37_79B9 ^ (seed as u32 * 0x0101_0101);
        while buf.len() < len {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            let chunk = [
                (state & 0xff) as u8,
                ((state >> 8) & 0xff) as u8,
                ((state >> 16) & 0xff) as u8,
                ((state >> 24) & 0xff) as u8,
                seed,
                seed.wrapping_mul(37),
                (buf.len() & 0xff) as u8,
                ((buf.len() >> 8) & 0xff) as u8,
            ];
            let take = chunk.len().min(len - buf.len());
            buf.extend_from_slice(&chunk[..take]);
        }
        buf
    }

    fn create_rar5_archive(
        archive_path: &Path,
        src_dir: &Path,
        solid: bool,
        file_count: usize,
        file_size: usize,
    ) -> Vec<(String, Vec<u8>)> {
        let mut expected = Vec::with_capacity(file_count);
        let mut inputs = Vec::with_capacity(file_count);
        for i in 0..file_count {
            let name = format!("rar_entry_{:02}.bin", i);
            let data = deterministic_payload(i as u8 + 1, file_size);
            let path = src_dir.join(&name);
            fs::write(&path, &data).unwrap();
            expected.push((name, data));
            inputs.push(path);
        }

        let solid_flag = if solid { "-s" } else { "-s-" };
        let mut cmd = Command::new("rar");
        cmd.args([
            "a",
            "-idq",
            "-ma5",
            "-m3",
            solid_flag,
            "-ep1",
            archive_path.to_str().unwrap(),
        ]);
        for input in &inputs {
            cmd.arg(input);
        }
        let out = cmd.output().expect("Failed to execute `rar` CLI");
        assert!(
            out.status.success(),
            "`rar` failed creating archive: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        expected
    }

    fn wait_for_mid_entry_and_kill(
        child: &mut std::process::Child,
        manifest_path: &Path,
        require_reclaimed_entry: bool,
    ) -> serde_json::Value {
        let start = std::time::Instant::now();
        let timeout = Duration::from_secs(15);

        let mut saw_manifest = false;
        let mut condition_met = false;

        while start.elapsed() < timeout {
            if let Ok(content) = fs::read_to_string(manifest_path) {
                if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&content) {
                    saw_manifest = true;
                    if let Some(entries) = parsed["entries"].as_object() {
                        let has_reclaimed = entries
                            .values()
                            .any(|e| e.get("state").and_then(|s| s.as_str()) == Some("Reclaimed"));
                        let has_progress = entries
                            .values()
                            .any(|e| e.get("state").and_then(|s| s.as_str()) != Some("Pending"));

                        if (require_reclaimed_entry && has_reclaimed)
                            || (!require_reclaimed_entry && has_progress)
                        {
                            condition_met = true;
                            break;
                        }
                    }
                }
            }

            if let Ok(Some(status)) = child.try_wait() {
                panic!(
                    "Child process exited prematurely with status {} before mid-entry condition was met (saw_manifest={}, require_reclaimed_entry={})",
                    status, saw_manifest, require_reclaimed_entry
                );
            }

            std::thread::sleep(Duration::from_millis(2));
        }

        assert!(
            saw_manifest,
            "Manifest was not created in time by child process"
        );
        assert!(
            condition_met,
            "Timed out waiting for mid-entry condition (require_reclaimed_entry={})",
            require_reclaimed_entry
        );

        let still_running = child.try_wait().expect("try_wait failed").is_none();

        #[cfg(unix)]
        unsafe {
            libc::kill(child.id() as i32, libc::SIGKILL);
        }
        #[cfg(not(unix))]
        {
            let _ = child.kill();
        }
        let _ = child.wait();

        assert!(
            still_running,
            "Child process had already finished before SIGKILL was delivered"
        );

        let manifest_content = fs::read_to_string(manifest_path).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&manifest_content)
            .expect("Manifest must be valid JSON even after SIGKILL");
        assert_eq!(parsed["version"], 1);
        parsed
    }

    #[test]
    fn test_sigkill_mid_entry_recovery_rar5_reclaimed() {
        if !rar_binary_available() {
            eprintln!("Skipping RAR5 reclaimed SIGKILL test: `rar` binary not found");
            return;
        }

        let work_dir = tempdir().unwrap();
        let src_dir = work_dir.path().join("src");
        let dest_dir = work_dir.path().join("dest");
        fs::create_dir_all(&src_dir).unwrap();
        fs::create_dir_all(&dest_dir).unwrap();

        let archive_path = work_dir.path().join("nonsolid.rar");
        let expected = create_rar5_archive(&archive_path, &src_dir, false, 6, 4 * 1024 * 1024);

        let bin_path = env!("CARGO_BIN_EXE_unpackr");
        let mut child = Command::new(bin_path)
            .args([
                "extract",
                archive_path.to_str().unwrap(),
                dest_dir.to_str().unwrap(),
                "--reclaim-archive",
                "--yes",
            ])
            .spawn()
            .expect("Failed to spawn unpackr child process");

        let manifest_path = dest_dir.join(".unpackr/manifest.json");
        let parsed = wait_for_mid_entry_and_kill(&mut child, &manifest_path, true);
        let has_persisted_reclaim = parsed["entries"].as_object().is_some_and(|entries| {
            entries
                .values()
                .any(|e| e.get("state").and_then(|s| s.as_str()) == Some("Reclaimed"))
        });
        assert!(
            has_persisted_reclaim,
            "Expected at least one reclaimed entry in manifest after SIGKILL"
        );

        let resume_output = Command::new(bin_path)
            .args([
                "resume",
                dest_dir.to_str().unwrap(),
                "--reclaim-archive",
                "--yes",
            ])
            .output()
            .expect("Failed to execute unpackr resume");
        assert!(
            resume_output.status.success(),
            "Resume failed on non-solid reclaimed RAR5: {}",
            String::from_utf8_lossy(&resume_output.stderr)
        );

        for (name, data) in &expected {
            let fpath = dest_dir.join(name);
            let actual = fs::read(&fpath)
                .unwrap_or_else(|e| panic!("Missing extracted file {:?}: {}", fpath, e));
            assert_eq!(
                actual.len(),
                data.len(),
                "Size mismatch for {} after RAR5 reclaimed resume",
                name
            );
            assert_eq!(
                actual, *data,
                "Content mismatch for {} after RAR5 reclaimed resume",
                name
            );
        }

        let verify_output = Command::new(bin_path)
            .args(["verify", dest_dir.to_str().unwrap()])
            .output()
            .expect("Failed to execute unpackr verify");
        assert!(
            verify_output.status.success(),
            "verify failed: {}",
            String::from_utf8_lossy(&verify_output.stderr)
        );
        let verify_str = String::from_utf8_lossy(&verify_output.stdout);
        assert!(
            verify_str.contains("Integrity Status:     PASS"),
            "Unexpected verify output: {}",
            verify_str
        );
    }

    #[test]
    fn test_sigkill_mid_entry_recovery_rar5_solid() {
        if !rar_binary_available() {
            eprintln!("Skipping RAR5 solid SIGKILL test: `rar` binary not found");
            return;
        }

        let work_dir = tempdir().unwrap();
        let src_dir = work_dir.path().join("src");
        let dest_dir = work_dir.path().join("dest");
        fs::create_dir_all(&src_dir).unwrap();
        fs::create_dir_all(&dest_dir).unwrap();

        let archive_path = work_dir.path().join("solid.rar");
        let expected = create_rar5_archive(&archive_path, &src_dir, true, 6, 4 * 1024 * 1024);

        let bin_path = env!("CARGO_BIN_EXE_unpackr");
        let mut child = Command::new(bin_path)
            .args([
                "extract",
                archive_path.to_str().unwrap(),
                dest_dir.to_str().unwrap(),
            ])
            .spawn()
            .expect("Failed to spawn unpackr child process");

        let manifest_path = dest_dir.join(".unpackr/manifest.json");
        let _parsed = wait_for_mid_entry_and_kill(&mut child, &manifest_path, false);

        let resume_output = Command::new(bin_path)
            .args(["resume", dest_dir.to_str().unwrap()])
            .output()
            .expect("Failed to execute unpackr resume");
        assert!(
            resume_output.status.success(),
            "Resume failed on solid RAR5: {}",
            String::from_utf8_lossy(&resume_output.stderr)
        );

        for (name, data) in &expected {
            let fpath = dest_dir.join(name);
            let actual = fs::read(&fpath)
                .unwrap_or_else(|e| panic!("Missing extracted file {:?}: {}", fpath, e));
            assert_eq!(
                actual.len(),
                data.len(),
                "Size mismatch for {} after RAR5 solid resume",
                name
            );
            assert_eq!(
                actual, *data,
                "Content mismatch for {} after RAR5 solid resume",
                name
            );
        }

        let verify_output = Command::new(bin_path)
            .args(["verify", dest_dir.to_str().unwrap()])
            .output()
            .expect("Failed to execute unpackr verify");
        assert!(
            verify_output.status.success(),
            "verify failed: {}",
            String::from_utf8_lossy(&verify_output.stderr)
        );
        let verify_str = String::from_utf8_lossy(&verify_output.stdout);
        assert!(
            verify_str.contains("Integrity Status:     PASS"),
            "Unexpected verify output: {}",
            verify_str
        );
    }
}
