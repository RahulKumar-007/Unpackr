<div align="center">

<img src="extra/unpackr.svg" alt="Unpackr logo" width="112" height="112" />

# Unpackr

**Extract huge ZIP & RAR archives even when your drive is almost full.**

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

By verifying each extracted chunk and punching sparse holes (`FALLOC_FL_PUNCH_HOLE` / `FSCTL_SET_ZERO_DATA`) into already-extracted regions of the archive, Unpackr breaks the 2× disk space barrier while keeping headers intact and memory usage low.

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

| Format | Read & Extract | Entry-Level `--reclaim-archive` | Mid-Entry `--stream-reclaim` | Integrity Verification |
| :--- | :---: | :---: | :---: | :--- |
| **ZIP / Zip64** *(Stored, Deflate, Deflate64, BZip2, Zstd)* | Yes | Yes | Yes | CRC-32 |
| **RAR4 / RAR5** *(non-solid, single-volume)* | Yes | Yes | Planned *(disabled in v1)* | CRC-32 / BLAKE2sp + BLAKE3 |
| **RAR4 / RAR5** *(solid or multi-volume)* | Yes | Blocked *(fail-closed)* | Blocked *(fail-closed)* | CRC-32 / BLAKE2sp + BLAKE3 |
| **Encrypted RAR4 / RAR5** *(`-p` / `-hp`)* | Yes *(with `--password`)* | Blocked *(fail-closed)* | Blocked *(fail-closed)* | CRC-32 / BLAKE2sp + BLAKE3 |
| **Encrypted ZIP** | Detected & rejected | Blocked *(fail-closed)* | Blocked *(fail-closed)* | — |

> [!NOTE]
> Unpackr is **safe by default**. Your source archive is opened read-only and never modified unless you explicitly opt into `--reclaim-archive`, and destructive modes prompt for confirmation first.
>
> - **Entry-level reclaim (`--reclaim-archive`):** Extracts and verifies one whole file, then frees that file's bytes from the archive before moving on. Use when your drive fits at least the largest single file.
> - **Mid-entry streaming (`--stream-reclaim`):** Frees chunks of the archive *while* a single huge file is still extracting (every 32 MiB by default). ZIP only; requires `--reclaim-archive`.

---

## Key Features

| Feature | What it gives you |
| :--- | :--- |
| **Quick Check & Space Plan** | Instant `YES / NO` feasibility verdict (`unpackr check` / GUI **Quick Check…**) plus detailed peak-overhead breakdown (`unpackr plan`) before touching disk. |
| **Progressive Space Reclamation** | Safely punches holes from already-verified parts of ZIP and non-solid RAR archives in place — plus mid-entry `--stream-reclaim` for oversized files inside ZIPs. |
| **Desktop App** | Clean Finder-style GUI with **System / Light / Dark** themes, drag-and-drop ZIP/RAR loading, a **40×6 live archive map**, **Pause / Stop safely**, and one-click **Resume**. |
| **Crash-Safe Resume** | Recovery manifest tracks every entry's state so you can pause, stop, or resume right where you left off after a power loss or interruption. |
| **Security Hardening** | Blocks Zip/RAR Slip traversal, escaping symlinks, Unix device nodes, decompression bombs, and strips SUID/SGID/world-writable bits; atomic rename writes. |
| **Fast Streaming CLI** | Low memory footprint, live progress bar, `--progress-json` streaming events, and shell completions (`bash`, `zsh`, `fish`, `powershell`, `elvish`). |

---

## Quick Start

### Desktop App

1. **Launch Unpackr** (double-click the app or run `unpackr` with no arguments).
2. Click **Quick Check…** for an instant yes/no answer on any `.zip` or `.rar`, or **Open Archive…** (or drag & drop) to load it.
3. Review the **Space Plan** to compare standard vs. reclaim disk requirements and choose a safe mode.
4. Click **Extract** and watch live progress on the 40×6 archive map. You can **Pause**, **Stop**, and **Resume** at any time.

### CLI

```bash
# 1. Instant yes/no check — will it physically fit on disk? (read-only)
unpackr check archive.zip
unpackr check archive.rar ./output

# 2. Full inspection & pre-flight space plan (read-only)
unpackr inspect archive.rar
unpackr plan archive.rar ./output

# 3. Extract safely (add --reclaim-archive to free space as you go)
unpackr extract archive.rar ./output

# 4. Resume a paused or interrupted extraction
unpackr resume ./output

# 5. Verify every extracted file against archive checksums
unpackr verify ./output
```

> [!IMPORTANT]
> For extreme low-space **ZIP** extractions with a single oversized file, add `--reclaim-archive --stream-reclaim --min-free-space 5GiB`.
> For non-solid **RAR4/RAR5** archives, use `--reclaim-archive` (without `--stream-reclaim`).
> Run `unpackr --help` or `unpackr <command> --help` for every flag and `--json` option.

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

> To build without RAR support, use `--no-default-features` (with whichever optional features you want: `gui`, `bench`, `zstd`, `bzip2`, `deflate64`). Building with default `rar` enabled requires Rust **1.89+**.

---

## License

Dual-licensed under either:

- **MIT License** ([LICENSE-MIT](LICENSE-MIT))
- **Apache License, Version 2.0** ([LICENSE-APACHE](LICENSE-APACHE))

at your option.
