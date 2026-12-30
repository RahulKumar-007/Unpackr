# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.0] - 2026-12-30

### Added
- **New Pure-Rust Archive Formats**: Added read & streaming extraction for **TAR** (`.tar`, `.tar.gz`, `.tar.bz2`, `.tar.xz`, `.tar.zst` via `tar` + `lzma-rust2` + existing codecs), **7-Zip** (`.7z`, solid/non-solid, `-p`/`-mhe=on` via `sevenz-rust2`), and **Encrypted ZIP** (ZipCrypto & WinZip AES AE-1/AE-2 using existing RustCrypto majors with zero duplicate dependencies).
- **Crash-Safe ZIP Tail Truncation (`--reclaim-mode tail-truncate`)**: Progressively shrinks eligible unencrypted ZIPs backward from the end down to `0` bytes (ideal for FAT32/exFAT/non-sparse filesystems), with atomic manifest persistence before CD truncation and EOCD-less resume.
- **RAR5 Mid-Entry `--stream-reclaim`**: Block-granular streaming hole punching for non-solid, single-volume, unencrypted RAR5 archives via serial `rars::codec::rar50::Unpack50Decoder` with `CountingRead` and `blake2s_simd` verification.
- **macOS & Linux Platform Reclamation / Sleep Guards**: Implemented macOS `F_PUNCHHOLE` hole punching, APFS sparse probing, macOS `caffeinate` / Linux `systemd-inhibit` `SleepGuard` (leak-tested, exits cleanly on `SIGKILL`), and added `macos-latest` to CI.
- **Safer Password Input & Selective Extraction**: Added `--password-stdin` and `-P`/`--prompt-password` in CLI, a masked in-memory **password modal** in GUI, repeatable `--include`/`--exclude` glob filters in CLI, and recursive **selective file checkboxes** in GUI (disabling reclaim/delete safely when filtering).
- **CLI & GUI QoL**: Added `--dry-run`, `--report <PATH>` (JSON/text on `check`, `plan`, `verify`), copyable Quick Check CLI command, Shift+drop Quick Check, default destination subdir, auto-open folder, OS notifications, extended GUI Settings (`io_buffer_mb`, `stream_interval_mb`, `max_ratio`, `collision_policy`), and multi-format Benchmark picker.
- **Performance & Release Tuning**: Added `[profile.release]` (`lto = "thin"`, `codegen-units = 1`, `opt-level = 3`, `strip = "symbols"`), bounded **parallel standard extraction** (sequential in reclaim mode), capped adaptive `IoBufferPool` with Linux `/proc/meminfo` probing, optional `--fast-verify` / batched parent-dir `fsync`, single-pass BLAKE3 gating, and background-threaded GUI inspection/planning/Quick Check.
- **Property/Fuzz & Stress Suites**: Added `tests/property_test.rs`, `tests/v030_features_test.rs`, `tests/stress_v030_{reclaim_formats,perf_parallel,fuzz_crash}.rs` (18,500+ adversarial fuzz inputs + 7 repeated `SIGKILL` recovery cycles), and RAR5 `SIGKILL` tests in `tests/crash_recovery_test.rs`.

### Changed
- **Modular Core**: Split RAR header scanners into `src/archive/{rar4_scan,rar5_scan}.rs` and extraction logic into `src/extraction/{engine_rar,preflight}.rs`.
- **Static Musl CLI & Older glibc Compatibility**: Enabled full format features (`bench,rar,zstd,bzip2,deflate64,tar,sevenz,zip-aes`) with `musl-gcc` on the static Linux CLI build, pinned GNU Linux release builds to `ubuntu-22.04` (glibc 2.35 compat), unified `zstd` to `0.14`, declared `rust-version = "1.89"`, and zeroized `SevenZSession` password buffers on drop.

### Fixed
- **TAR Root `./` Entry**: Fixed extraction failure on tarballs created with `tar -cf out.tar .` by skipping benign `.`/`./` directory entries in `TarInspector` and `TarExtractor` while keeping `src/security/path.rs` strict.
- **Partially Punched RAR5 Resume**: Fixed `verify_archive_identity_with_password` so entries in `Extracting` state with `last_punched_offset.is_some()` enter structural validation instead of failing with a false tamper error.
- **RAR5 Extra-Area Bounds**: Bounded `read_vint_slice` in `rar5_extra_has_encryption` to `&extra[..rec_end]`.
- **Parallel Extraction & GUI Edge Cases**: Fixed duplicate-name race (falls back sequentially), capped parallel worker buffer pools, fixed `set_entry_extracting` dirty flag for early-cancel persistence, and fixed root-folder `row_selection_state` and macOS `osascript` newline escaping.

## [0.2.1] - 2026-12-29

### Fixed
- **GUI layout, resizing & button polish** — Fixed toolbar right-side control vertical alignment (uniform 32 px centered rects across `Plan`, List/Icon toggle, `Open`, and `Search`), hid the List/Icon toggle outside archive folder views, fixed `drive_meter` vertical inversion, fixed `archive_map` legend order and narrow-width overflow, and disambiguated `free_space_chart` Y-axis labels for small deltas.
- **Responsive narrow windows & drawers** — Reserved action button width before status text in the Live view so buttons never overlap on narrow windows, tightened `plan_panel` spacing so `Reclaim space in place` fits at 640 px drawer height, clamped modal button widths down to 280 px, and guarded `Escape` when the narrow Plan drawer is open.
- **Truncation, contrast & path display** — Added middle/ellipsis truncation to `path_bar` crumbs and `RECENT ARCHIVES` rows, clamped deep folder indentation, made empty-state cards span full width, darkened `accent_button` on press in both themes, fixed `folder`/`archive` pluralization, and stripped Windows `\\?\` verbatim prefixes from UI display paths.

## [0.2.0] - 2026-12-29

### Added
- **RAR4 & RAR5 Archive Support** (pure-Rust `rars = "=0.13.6"`, Apache-2.0, zero C/C++ toolchain, no proprietary UnRAR license restriction; default-enabled `rar` Cargo feature with clean `--no-default-features` fallback).
- **Safe Non-Solid RAR In-Place Reclamation**: Independent read-only RAR4/RAR5 block-header scanner verifies header CRCs and exact non-overlapping payload offsets so entry-level `--reclaim-archive` preserves interleaved headers, `QO`, `RR`, and `ENDARC` blocks. Solid, multi-volume, split, encrypted, overlapping, and truncated archives fail closed.
- **Quick Check (`unpackr check` / GUI `Quick Check…` & per-row `Check`)**: Fast read-only feasibility check defaulting to a `0 B` safety floor to immediately answer `YES / NO` and show the exact shortfall (catching impossible drives upfront).
- **Persistent Quick Check Modal & Queue Format Badges**: Desktop GUI now opens a structured Quick Check result modal with an **Open in Plan** action, per-row **Check** buttons in the file browser, and format/solid/multi-volume badges on resumable queue jobs.
- **BLAKE3 & Safe Symlink Verification**: v1-compatible manifest additions (`format`, `is_solid`, `is_multi_volume`, `reclaim_supported`, `volumes`, `has_crc32`, `blake3`, `reclaimable`, `is_symlink`, `symlink_target`) with target-tamper detection for both RAR5 redirection and RAR4 payload symlinks.
- **End-to-End RAR Test Suite**: Deterministic fixture generator (`tests/generate_test_rar_archives.py`) and integration suite (`tests/rar_test.rs`) verified against `rar 7.00` / `unrar 7.00` / `7z 23.01`.
- **Encrypted RAR Support (`--password`)**: Added in-memory-only `--password` support across `inspect`, `check`, `plan`, `extract`, and `resume` for encrypted `-p` (data) and `-hp` (data + headers) RAR archives (redacted in `Debug`, never persisted to `manifest.json` or logs; read-only extraction only with in-place reclamation still failing closed).

### Changed
- **Format-Aware CLI & GUI**: `inspect`, `plan`, `bench`, `status`, `verify`, `progress`, desktop file pickers, drag-and-drop, breadcrumbs, archive map labels, and multi-volume post-verify cleanup now handle ZIP, Zip64, RAR4, and RAR5 seamlessly.
- **CI Workflow**: Added `paths-ignore` for docs-only pushes and added `cargo test --no-default-features --test rar_test` to verify the disabled-RAR fallback path.

## [0.1.1] - 2026-09-28

### Fixed
- **docs.rs & Nightly Rustc Build Fix**: Configured `eframe` with `default-features = false` and explicitly selected `["default_fonts", "glow", "wayland", "x11"]`, dropping the transitive `accesskit -> rustix 0.37.28` dependency chain that failed to compile on nightly `rustc` due to deprecated `rustc_attrs`.
- **Docs Configuration**: Added `[package.metadata.docs.rs]` target and feature configuration.
- **Cargo Lint**: Removed redundant `package.homepage` that matched `package.repository`.
- **Rustdoc Warnings**: Fixed unescaped HTML tag in CLI documentation and added crate-level documentation to `lib.rs`.

## [0.1.0] - 2026-09-24

### Security & Reliability Hardening
- **P0-01 Crash Safety**: Added explicit parent directory `fsync` following atomic manifest renames in `ExtractionManifest::save_atomic`.
- **P0-02 Path Sanitization**: Enforced strict UTF-8 decoding for ZIP entry names, rejecting non-UTF8 and `\u{FFFD}` sentinel bypasses.
- **P0-03 Inode Protection**: Configured default `max_entries` limit (100,000) to protect against inode exhaustion attacks.
- **P0-04 State Persistence**: Added warning logs and explicit tracking if `set_entry_failed()` persistence encounters I/O errors.
- **P1-01 I/O Overhead Reduction**: Introduced dirty count and time-based manifest checkpointing (saving every 100 entries or 1 second) rather than flushing on every entry.
- **P1-02 State Inversion Guard**: Set entries to `Verified` only after hole punching succeeds to ensure consistent state recovery.
- **P1-03 Symlink Handling**: Implemented safe symlink extraction validating targets against destination directory bounds.
- **P1-04 Canonicalization**: Canonicalized destination roots prior to traversal checks to mitigate symlink aliasing attacks.
- **P1-05 Dependency Hygiene**: Gated the `zip` crate behind the `bench` feature, moving test usage to dev-dependencies.
- **P1-06 CI/CD Pipeline**: Added GitHub Actions workflow (`.github/workflows/ci.yml`) checking formatting, clippy lints, and test suites.
- **P2-01 Permissions**: Stripped group-writable (`0o020`) bits along with world-writable and SUID/SGID bits.
- **P2-02 Robust CLI Enums**: Added strict `clap::ValueEnum` validation and error handling for `--collision` arguments.
- **P2-03 Traversal Protection**: Sanitized `job_id` against directory traversal characters before global job lookups.
- **P2-04 Fallocate Error Mapping**: Mapped `ENOTSUP` and `EINVAL` to `ReclamationError::UnsupportedFilesystem`.
- **P2-05 Filesystem Warning**: Added a one-time non-verbose warning when hole punching is unsupported (e.g., tmpfs).
- **P2-06 Manifest Version Validation**: Validated manifest version upon loading to prevent schema mismatches.
- **P2-07 Code Deduplication**: Unified extraction and resume processing loops into `process_entries()`.
- **P2-08 Tiered Bomb Defense**: Implemented tiered compression ratio checks across file sizes to catch sub-10MB zip bombs.
- **P2-09 Broken Pipe Handling**: Reset `SIGPIPE` to default behavior on Unix and handled `ErrorKind::BrokenPipe`.
- **P2-10 Resume Optimization**: Cached and reused archive inspection during resume identity verification.
- **P2-11 Allocation Elimination**: Replaced central directory comment string allocations with `Seek` skips.
- **P2-12 Memory Optimization**: Eliminated redundant duplicate entry name storage in manifest records.
- **P2-13 Destination Locking**: Implemented advisory file locking (`.lock`) to prevent concurrent extractions to the same destination.
- **P3-02 Deterministic Job IDs**: Removed wall-clock timestamps from Job IDs to derive deterministic identifiers from archive stem and identity prefix.
- **P3-08 Multi-disk Rejection**: Explicitly rejected multi-disk ZIP archives before processing.
- **P3-09/P3-10 SparseWriter SWAR**: Replaced unsafe pointer alignment with safe SWAR `as_chunks::<8>()` zero checks and added debug Drop guards.
- **P3-12 Documentation**: Documented default `<destination>/.unpackr/` path for `--state-dir`.
- **P3-14 Windows Devices**: Added `COM0`, `LPT0`, `CONIN$`, and `CONOUT$` to reserved Windows device name checks.
- **P3-16 Lint Attributes**: Added `#![warn(clippy::all)]` and `#![warn(unused_imports, dead_code)]`.
- **P3-03–P3-07 Test Coverage**: Added comprehensive integration tests for ZIP64 inspection, unsupported compression errors, CRC-32 mismatches, CLI JSON formats, and shell completions.
