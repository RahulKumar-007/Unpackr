<div align="center">

<img src="extra/unpackr.svg" alt="Unpackr logo" width="112" height="112" />

# Unpackr

**Extract huge ZIP, RAR, TAR, and 7Z archives even when your drive is almost full.**

[![Crates.io](https://img.shields.io/crates/v/unpackr.svg)](https://crates.io/crates/unpackr)
[![Documentation](https://docs.rs/unpackr/badge.svg)](https://docs.rs/unpackr)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![CI](https://github.com/RahulKumar-007/Unpackr/actions/workflows/ci.yml/badge.svg)](https://github.com/RahulKumar-007/Unpackr/actions/workflows/ci.yml)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey.svg)](#installation)

A fast, safe archive extractor with progressive in-place space reclamation, crash-safe resume, instant feasibility checks, and a Finder-style desktop app — built in pure Rust.

<br />

<img src="unpackr-explained.gif" alt="How Unpackr reclaims space in place during extraction" width="820" />

<br />

<sub>*Extract, verify, and reclaim blocks as you go — instead of keeping two full copies on disk at once.*</sub>

</div>

---

## Why Unpackr?

Conventional extractors keep the entire archive **and** every extracted file on disk simultaneously:

```text
Standard extractor:   [████████ Archive ████████][████████ Extracted Files ████████]
                      └─────────────── Peak ≈ Archive + Extracted ────────────────┘

Unpackr (in-place):   [··freed··][███ Remaining ███][███ Extracted ███]
                      └────────── Peak ≈ max(Archive, Extracted) + slack ─────────┘
```

By verifying each extracted chunk and reclaiming already-extracted regions of the archive — via sparse hole punching (`FALLOC_FL_PUNCH_HOLE` on Linux, `F_PUNCHHOLE` on macOS, `FSCTL_SET_ZERO_DATA` on Windows) or progressive tail truncation (`--reclaim-mode tail-truncate`) on non-sparse filesystems — Unpackr breaks the 2× disk space barrier while keeping headers intact and memory usage low.

---

## Real-World Space Savings

Measured on actual archives without keeping a full second copy on disk *(archive names omitted)*:

| Workload | Archive Size | Extracted Size | Standard Tool *(extra free space needed)* | Unpackr *(extra free space used)* | Peak Saved | Result |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **Large Zip64 archive** *(154 files, 70.9 GiB single file)* | `200 GiB` | `208.6 GiB` | **`208.6 GiB`** *(`~408.6 GiB` total)* | **`8.3 GiB`** *(ran with `25.2 GiB` free)* | **~96% less overhead** | `154/154` verified, `~12 MiB` RAM |
| **Multi-file RAR5 archive** *(449 files, 43 dirs)* | `98.1 MB` | `212.0 MB` | **`212.0 MB`** *(`~310.1 MB` total)* | **`119.3 MB`** *(ran in `237 MB` volume)* | **`92.7 MB` saved** *(44% less)* | `93.4 MB` (`98.2%`) reclaimed, `492/492` verified |
| **High-ratio RAR5 archive** *(1,823 entries, 4.5× expansion)* | `1.09 GB` | `4.92 GB` | **`4.92 GB`** *(`~6.01 GB` total)* | **`3.87 GB`** *(`~4.96 GB` total)* | **`1.05 GB` saved** | `unpackr check` catches smaller drives upfront |

> [!TIP]
> **Not sure if an archive will fit?** Run `unpackr check <archive>` (or click **Quick Check…** in the desktop app) before extracting. It immediately reports **YES / NO** based on real free space — catching impossible drives (like a `4.92 GB` payload on a `1.4 GB` disk) without touching a single byte.

---

## Supported Formats & Reclamation Matrix

Built with **pure Rust** (`MIT OR Apache-2.0`, zero C/C++ toolchain, no proprietary UnRAR license restriction):

| Format | Read & Extract | Entry-Level `--reclaim-archive` | Mid-Entry `--stream-reclaim` | Tail Truncation (`--reclaim-mode tail-truncate`) | Integrity Verification |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **ZIP / Zip64** *(Stored, Deflate, Deflate64, BZip2, Zstd)* | Yes | Yes | Yes | Yes *(unencrypted, single-volume)* | CRC-32 |
| **Encrypted ZIP** *(ZipCrypto, WinZip AES AE-1 / AE-2)* | Yes *(with password)* | Blocked *(fail-closed)* | Blocked *(fail-closed)* | Blocked *(fail-closed)* | CRC-32 / HMAC-SHA1-80 |
| **RAR5** *(non-solid, single-volume)* | Yes | Yes | Yes *(per-block)* | Blocked *(fail-closed)* | CRC-32 / BLAKE2sp + BLAKE3 |
| **RAR4** *(non-solid, single-volume)* | Yes | Yes | Blocked *(fail-closed)* | Blocked *(fail-closed)* | CRC-32 + BLAKE3 |
| **RAR4 / RAR5** *(solid or multi-volume)* | Yes | Blocked *(fail-closed)* | Blocked *(fail-closed)* | Blocked *(fail-closed)* | CRC-32 / BLAKE2sp + BLAKE3 |
| **Encrypted RAR4 / RAR5** *(`-p` / `-hp`)* | Yes *(with password)* | Blocked *(fail-closed)* | Blocked *(fail-closed)* | Blocked *(fail-closed)* | CRC-32 / BLAKE2sp + BLAKE3 |
| **TAR** *(`.tar`, `.tar.gz`, `.tar.bz2`, `.tar.xz`, `.tar.zst`)* | Yes | Blocked *(streamed)* | Blocked *(streamed)* | Blocked *(streamed)* | BLAKE3 |
| **7-Zip** *(`.7z`, solid / non-solid, `-p` / `-mhe=on`)* | Yes *(with password if encrypted)* | Blocked *(fail-closed)* | Blocked *(fail-closed)* | Blocked *(fail-closed)* | CRC-32 / BLAKE3 |

> [!NOTE]
> Unpackr is **safe by default**. Your source archive is opened read-only and never modified unless you explicitly opt into `--reclaim-archive`, and destructive modes prompt for confirmation first.
>
> - **Entry-level reclaim (`--reclaim-archive`):** Extracts and verifies one whole file, then frees that file's bytes from the archive before moving on. Use when your drive fits at least the largest single file.
> - **Reclaim mode (`--reclaim-mode`):** `auto` (default) uses hole punching when supported and falls back to tail truncation on eligible ZIPs; `hole-punch` forces sparse hole punching (`FALLOC_FL_PUNCH_HOLE` / `F_PUNCHHOLE` / `FSCTL_SET_ZERO_DATA`); `tail-truncate` progressively shrinks eligible unencrypted ZIPs down to `0` bytes from the end backward (ideal for FAT32/exFAT/non-sparse drives).
> - **Mid-entry streaming (`--stream-reclaim`):** Frees chunks of the archive *while* a single huge file is still extracting (every 32 MiB by default). Supported for **ZIP** and **non-solid RAR5** (per-block); requires `--reclaim-archive`.

---

## Key Features

| Feature | What it gives you |
| :--- | :--- |
| **Quick Check & Space Plan** | Instant `YES / NO` feasibility verdict (`unpackr check` / GUI **Quick Check…**) plus detailed peak-overhead breakdown (`unpackr plan`) before touching disk. |
| **Progressive Space Reclamation** | Safely punches holes in place on Linux, macOS (`F_PUNCHHOLE`), and Windows — plus crash-safe **Tail Truncation** for eligible ZIPs and **per-block `--stream-reclaim`** for ZIP and non-solid RAR5. |
| **Safer Password Input** | Encrypted ZIP (ZipCrypto & WinZip AES AE-1/AE-2), RAR4/5 (`-p`/`-hp`), and 7Z (`-p`/`-mhe=on`) via `--password-stdin` or interactive `-P`/`--prompt-password` (kept strictly in memory, never saved or echoed). |
| **Selective Extraction & Dry Run** | Repeatable `--include` / `--exclude` glob filters (automatically disables reclaim and archive deletion for safety) plus `--dry-run` simulation with zero disk writes. |
| **Exportable Reports** | `--report <PATH>` on `check`, `plan`, and `verify` writes structured JSON (`.json` or `--json`) or plain-text reports, creating parent directories automatically with zero password leakage. |
| **Desktop App** | Clean Finder-style GUI with **System / Light / Dark** themes, drag-and-drop ZIP/RAR/TAR/7Z loading, masked **in-memory password modal**, **tail-truncate selector**, **selective file checkboxes**, keyboard shortcuts (`Ctrl+O`, `Ctrl+F`, `Space`, `Ctrl+,`), a **40×6 live archive map**, **Pause / Stop safely**, and one-click **Resume**. |
| **Crash-Safe Resume & Sleep Guard** | Recovery manifest tracks every entry's state (including `reclaim_mode` and tail-truncation offset) so you can pause, stop, or resume cleanly; OS sleep is inhibited during active extractions (`--allow-sleep` opts out). |
| **Security Hardening** | Blocks Zip/RAR/TAR/7Z Slip traversal, escaping symlinks, Unix device nodes, decompression bombs, and strips SUID/SGID/world-writable bits; atomic rename writes. |
| **Fast Streaming CLI** | Low memory footprint, **parallel standard extraction** (sequential in reclaim mode), capped adaptive buffer pooling, optional `--fast-verify` mode, live progress bar, `--progress-json` streaming events, and shell completions (`bash`, `zsh`, `fish`, `powershell`, `elvish`). |
| **Responsive & Tuned** | Background-threaded GUI inspection, planning, and Quick Check (stays fluid on 10k+ entry archives); LTO-tuned, stripped release builds (`cargo build --release`). |
| **Hardened & Stress-Tested** | Modularized parsers/engines (`rar4_scan`, `rar5_scan`, `engine_rar`, `preflight`), `proptest` fuzzing (18,500+ adversarial inputs), and automated `SIGKILL` recovery cycles across ZIP `TailTruncate`, non-solid reclaimed RAR5, and solid RAR5. |

---

## Quick Start

### Desktop App

1. **Launch Unpackr** (double-click the app or run `unpackr` with no arguments).
2. Click **Quick Check…** for an instant yes/no answer on any `.zip`, `.rar`, `.tar*`, or `.7z`, or **Open Archive…** (or drag & drop) to load it. Encrypted archives prompt via a masked in-memory password modal.
3. Browse entries (optionally check specific files for selective extraction) and review the **Space Plan** to choose `auto`, `hole-punch`, or `tail-truncate`.
4. Click **Extract** and watch live progress on the 40×6 archive map. You can **Pause**, **Stop**, and **Resume** at any time.

### CLI

```bash
# 1. Instant yes/no check — will it physically fit on disk? (read-only)
unpackr check archive.zip
unpackr check archive.tar.zst ./output --report reports/check.json

# 2. Full inspection & pre-flight space plan (read-only)
unpackr inspect archive.rar
unpackr plan archive.7z ./output --report reports/plan.txt

# 3. Extract safely (dry-run first, --fast-verify skips BLAKE3/batched fsync in standard mode, or --reclaim-archive)
unpackr extract archive.zip ./output --dry-run
unpackr extract archive.zip ./output --fast-verify
unpackr extract archive.zip ./output --reclaim-archive --reclaim-mode tail-truncate

# 4. Encrypted or selective extraction (password kept in memory only)
printf '%s\n' "$PASS" | unpackr extract secret.zip ./output --password-stdin
unpackr extract bundle.tar.gz ./output --include 'docs/**' --exclude '*.tmp'

# 5. Resume a paused or interrupted extraction
unpackr resume ./output

# 6. Verify every extracted file (and optionally export a JSON report)
unpackr verify ./output --report reports/verify.json
```

> [!IMPORTANT]
> For extreme low-space **ZIP** or non-solid **RAR5** extractions with a single oversized file, add `--reclaim-archive --stream-reclaim --min-free-space 5GiB`.
> For non-sparse filesystems (such as exFAT/FAT32), use `--reclaim-archive --reclaim-mode tail-truncate` on eligible unencrypted ZIPs.
> Run `unpackr --help` or `unpackr <command> --help` for every flag, `-P`/`--prompt-password`, `--allow-sleep`, and `--json` option.

---

## Installation

### Download Pre-built Releases

Grab the latest binaries from **[GitHub Releases](https://github.com/RahulKumar-007/Unpackr/releases)**:

- **Windows:** `.zip` archive (desktop GUI + CLI)
- **Linux:** `.AppImage`, `.deb`, `.rpm`, and static CLI `.tar.gz`
- **macOS:** `.tar.gz` archives (`x86_64` and `arm64`)

### Build from Source

```bash
git clone https://github.com/RahulKumar-007/Unpackr.git
cd Unpackr
cargo build --release
```

> To build a minimal binary, use `--no-default-features` and opt into whichever optional features you want: `gui`, `bench`, `rar`, `tar`, `sevenz`, `zip-aes`, `zstd`, `bzip2`, `deflate64`. Building with default `rar` enabled requires Rust **1.89+**.

---

## License

Dual-licensed under either:

- **MIT License** ([LICENSE-MIT](LICENSE-MIT))
- **Apache License, Version 2.0** ([LICENSE-APACHE](LICENSE-APACHE))

at your option.
