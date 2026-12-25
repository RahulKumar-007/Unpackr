<div align="center">

<img src="extra/unpackr.svg" alt="Unpackr logo" width="128" height="128" />

# Unpackr

**Extract huge ZIP archives even when your drive is almost full.**

[![Crates.io](https://img.shields.io/crates/v/unpackr.svg)](https://crates.io/crates/unpackr)
[![Documentation](https://docs.rs/unpackr/badge.svg)](https://docs.rs/unpackr)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![CI](https://github.com/RahulKumar-007/Unpackr/actions/workflows/ci.yml/badge.svg)](https://github.com/RahulKumar-007/Unpackr/actions/workflows/ci.yml)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux-lightgrey.svg)](#installation)

A fast, safe archive extractor with progressive space reclamation, crash-safe resume, and a clean Finder-style desktop app — built in Rust.

</div>

---

## Why Unpackr?

Normally, extracting a 200 GB ZIP requires **400+ GB of free space** (the archive plus the extracted files side by side). **Unpackr** breaks that limit by safely freeing disk space from the archive as you go, verifying every file with CRC-32 as it extracts, and keeping memory usage low.

- **Real-world tested:** Extracted a **200 GiB Zip64 archive** (208.6 GiB uncompressed, including a single 70.9 GiB file) on a Windows drive with only **25.2 GiB free** — peaking at just **8.3 GiB** of extra disk space and **~12 MiB** of RAM, with **154/154** files verified.
- **Safe by default:** Your original ZIP is never modified unless you explicitly choose to reclaim space, and destructive modes ask for confirmation first.

---

## Key Features

- **Finder-style desktop GUI** — Clean, browsable interface with **System / Light / Dark** themes, drag-and-drop ZIP loading, a **40×6 live archive map**, **Pause / Stop safely**, and one-click **Resume**.
- **Pre-flight Space Plan** — Check whether your archive fits before extracting, with clear space estimates and safety warnings.
- **Progressive space reclamation** — Safely reclaims space from already-extracted parts of the archive in place (including mid-entry for single oversized files) while respecting your free-space floor.
- **Crash-safe resume** — Tracks progress in a recovery manifest so you can pause, stop, or pick up where you left off after an interruption.
- **Fast streaming CLI** — Lightweight command-line tool with live progress output, JSON mode, and support for **Stored, Deflate, Deflate64, BZip2, and Zstd** archives.
- **Cross-platform** — Supports **Windows** (NTFS/ReFS) and **Linux**.

---

## Quick Start

### Desktop App

1. **Launch Unpackr** (double-click the app or run `unpackr` with no arguments).
2. **Open or drag & drop** a `.zip` file into the window and pick a destination folder.
3. **Review the Space Plan** to see disk space needs and choose whether to reclaim space.
4. **Click Extract** — watch the live progress and 40×6 archive map. You can **Pause** or **Stop** safely at any time and **Resume** later.

### CLI

```bash
# 1. Inspect archive contents without extracting
unpackr inspect archive.zip

# 2. Check free space requirements (read-only)
unpackr plan archive.zip ./output

# 3. Extract safely (add --reclaim-archive to free space as you go)
unpackr extract archive.zip ./output

# 4. Resume a paused or interrupted extraction
unpackr resume ./output
```

> **Tip:** For extreme low-space extractions, add `--reclaim-archive --stream-reclaim --min-free-space 5GiB`. Run `unpackr --help` or `unpackr <command> --help` to see all options.

---

## Installation

### Download Pre-built Releases

Grab the latest binaries from **[GitHub Releases](https://github.com/RahulKumar-007/Unpackr/releases)**:

- **Windows:** `.zip` archive (desktop GUI + CLI)
- **Linux:** `.AppImage`, `.deb`, `.rpm`, and static CLI `.tar.gz`

### Build from Source

```bash
git clone https://github.com/RahulKumar-007/Unpackr.git
cd Unpackr
cargo build --release
```

---

## License

Dual-licensed under either:

- **MIT License** ([LICENSE-MIT](LICENSE-MIT))
- **Apache License, Version 2.0** ([LICENSE-APACHE](LICENSE-APACHE))

at your option.
