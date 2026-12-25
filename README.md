<div align="center">

# Unpackr

**Extract a 200 GiB Zip64 archive on a drive with only 25 GiB free — using ~12 MiB of RAM.**

[![Crates.io](https://img.shields.io/crates/v/unpackr.svg)](https://crates.io/crates/unpackr)
[![Documentation](https://docs.rs/unpackr/badge.svg)](https://docs.rs/unpackr)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![CI](https://github.com/RahulKumar-007/Unpackr/actions/workflows/ci.yml/badge.svg)](https://github.com/RahulKumar-007/Unpackr/actions/workflows/ci.yml)
[![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20Windows%20NTFS%20%7C%20macOS-lightgrey.svg)](#installation)

A high-performance, low-disk-space archive extraction engine and native desktop app built in Rust.
**Unpackr** breaks the classic $2\times$ storage barrier by progressively punching sparse filesystem holes out of already-consumed archive blocks **in-place** — on both **Linux (`fallocate`)** and **Windows NTFS/ReFS (`FSCTL_SET_ZERO_DATA`)** — with strict structural safety barriers, hard free-space guardrails, streaming multi-codec decompression, CRC-32 verification, and crash-safe manifests.

</div>

---

## Proof of Concept: 200 GiB Zip64 on a 25 GiB Free Drive

We stress-tested Unpackr on Windows NTFS (`C:\`, `4,096 B` cluster size, `65,536 B` sparse unit) against a real **200.00 GiB Zip64 archive** containing **154 entries** (`109 Zstd` + `45 Stored`, **208.62 GiB uncompressed**), including a single **`70.93 GiB` file** and a **`26.58 GiB` file** — with only **25.20 GiB** free on the drive.

```text
Standard Extraction (unzip / 7z / Explorer):
  Requires Archive (200.0 GiB) + Output (208.6 GiB)  ≈ 408.6 GiB  ❌ IMPOSSIBLE

Entry-Level Hole Punching (--reclaim-archive):
  Blocked by single 70.93 GiB file                   ≈  75.1 GiB  ❌ IMPOSSIBLE

Unpackr Mid-Entry Streaming (--reclaim-archive --stream-reclaim):
  Peak Net Disk Overhead on C:\                      =   8.29 GiB  ✅ SUCCEEDED
  ███████████░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░  (11.71 GiB under 20 GiB budget!)
```

| Metric | Measured Result |
| :--- | :--- |
| **Archive Size (logical)** | `214,750,829,461 B` (`200.002 GiB`, Zip64, 154 entries) |
| **Total Extracted Output** | `224,001,120,469 B` (`208.617 GiB`, 112 files, 42 dirs) |
| **Largest Single Entry** | **`70.925 GiB`** (`69.897 GiB` compressed Zstd — nearly $3\times$ free space!) |
| **Archive Reclaimed In-Place** | **`214,744,825,856 B` (`99.9972%` freed)** |
| **Leftover Archive Physical Size** | **`5.75 MiB`** sparse skeleton (valid & parseable ZIP) |
| **Baseline → Lowest `C:\` Free Space** | `25.202 GiB` → **`16.915 GiB`** (`11.915 GiB` above 5 GiB safety floor) |
| **Peak Net Disk Overhead (OS-verified)** | **`8.287 GiB`** (`11.713 GiB` under 20 GiB cap) |
| **Memory Usage (Working Set)** | **`9.7 – 16.2 MiB` flat** throughout the entire run |
| **Post-Extraction Full CRC-32 Verify** | **`154 / 154` verified — `0` failures** |
| **Elapsed Time / Avg Throughput** | `1h 14m 57s` / `47.5 MB/s` uncompressed (I/O-bound: `346s` CPU total) |

---

## Native Desktop GUI

![Unpackr Native Desktop GUI](extra/screenshot.png)

Built with **`eframe` / `egui`**, the desktop app gives you complete control over low-space extraction without memorizing flags:

- **Pre-Extraction Space Budget Card** — Powered by the same `plan` engine as the CLI. Displays logical vs physical archive size, uncompressed total, net expansion, target drive free space, filesystem sparse granularity badge (e.g. `NTFS 64 KiB`), verdict pill (`StandardOk` / `EntryReclaimOk` / `StreamReclaimRequired` / `Infeasible` / `Blocked`), comparison bars for Standard vs Entry-Reclaim (best order) vs Stream-Reclaim peaks, and upfront warnings (read-only, overlaps, encryption, unsupported codecs).
- **Live Extraction & Verification Dashboard** — Triple progress bars (overall extracted %, current entry %, archive reclaimed % with shrinking physical size), real-time **Overhead vs Cap** and **Free Space vs Floor** gauges (amber/rose as headroom tightens), rolling **throughput sparkline**, elapsed timer, ETA, and live `VerifyProgress` card.
- **Full Low-Space Controls** — Toggle `--reclaim-archive`, `--stream-reclaim` (with destructive-mode warning banner), stream reclaim interval, human-readable **Min Free Space** (`5GiB`) and **Max Disk Overhead** (`20GiB`) with inline validation, I/O buffer size (`1–64 MiB`), **Entry Order** (`Offset` / `SmallestFirst` / `BestRatio`), **Allow Sleep**, and **Delete Archive After Verify**.
- **Richer Archive Inspector** — Sortable by index, path, method, compressed, uncompressed, and **Net Expansion**; codec badges (`Stored`, `Deflate`, `Deflate64`, `BZip2`, `Zstd`); flag pills (`ENC`, `DD`, `!UNSUPP`); subtle amber/rose highlight on entries larger than current free space; and enhanced CSV export (`encrypted,data_descriptor,net_expansion`).
- **Post-Extraction Action Bar** — Displays OS-measured free-space delta (`baseline → min → final`), skeleton zip size, and I/O diagnostics, with one-click **Open Folder**, **Verify All (CRC-32)**, and a **Delete Sparse Skeleton** button gated *strictly* on `0` verification failures for that exact job (with a modal confirmation dialog).

---

## Key Features

### Storage Reclamation & Low-Space Engine
- **In-Place Hole Punching (Cross-Platform)**
  - **Linux:** `fallocate(FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE)` aligned to `4,096 B` blocks.
  - **Windows NTFS / ReFS:** `FSCTL_SET_SPARSE` + `FSCTL_SET_ZERO_DATA` aligned to empirically verified **`65,536 B` (`64 KiB`)** sparse allocation units (on NTFS, sub-64 KiB sequential punches free `0 B`, so Unpackr aligns strictly to `64 KiB` chunks).
  - **Exact Physical Measurement:** `st_blocks * 512` on Unix, `GetCompressedFileSizeW` on Windows (`SetLastError(NO_ERROR)` clean), and `GetDiskFreeSpaceExW` / `statvfs` for live free space.
- **Mid-Entry Streaming Reclamation (`--stream-reclaim`)**
  - Punches already-consumed compressed chunks *while* a massive entry is still decompressing — allowing a **70.93 GiB** single file to extract on a drive with **25 GiB** free.
  - Tracks **exact confirmed consumed input bytes** (never buffered unread input!) via caller-owned buffers minus a `1 MiB` safety margin.
  - Runs on a **decoupled background hole-punch worker thread (`AsyncPunchWorker`)** over a bounded `sync_channel(4)` so NTFS metadata flushes overlap with decompression and always join cleanly before tail-punching.
- **Hard Free-Space Guardrails**
  - `--min-free-space` / `--min-free-bytes` (hard safety floor) and `--max-disk-overhead` (net free-space delta cap) accept human-readable units (`5GiB`, `20GB`, `512MiB`, or raw bytes).
  - Checked **before every entry** and **continuously mid-entry**; fails closed on query errors and aborts cleanly with `InsufficientDiskSpace` before your OS runs out of disk.
- **Smart Entry Scheduling (`--entry-order`)**
  - `offset` (default, best sequential SSD read-ahead), `smallest-first`, or `best-ratio` (highest `compressed / uncompressed` first to reclaim maximal space per byte written when entry-level reclaim *almost* fits).
- **Pre-Flight Feasibility Planner (`unpackr plan`)**
  - Strictly read-only analysis of Zip64 metadata, compression codecs, encryption/data-descriptor flags, overlaps, archive writability, target volume sparse support & granularity, free space, simulated peaks across all 3 entry orders, verdict, and exact recommended CLI command.
- **Windows I/O & Power Safeguards**
  - `FILE_FLAG_SEQUENTIAL_SCAN` read-ahead handle (independent from the RW punch handle — zero shared file pointer).
  - Configurable `--io-buffer-size` (`4 MiB` default, clamped `64 KiB..=64 MiB`).
  - Automatic RAII **sleep prevention** via `SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED)` during long extractions (opt-out with `--allow-sleep`).
  - Upfront `check_reclaim_writable` probe (catches read-only attributes, ACLs, and Windows exclusive locks before touching anything).
  - Optional `--delete-archive-after-verify` (deletes the leftover sparse skeleton **only** after full CRC-32 verification passes with `0` failures and `0` skipped entries).
- **Unified `StreamingDecoder` Codec Architecture**
  - All codecs share one exact-consumed-input streaming trait (`src/extraction/decoder.rs`), so `--stream-reclaim`, `AsyncPunchWorker`, and guardrails work uniformly across:
    - **Stored** (method `0`) — always enabled
    - **Deflate** (method `8`) — always enabled
    - **Deflate64** (method `9`) — pure-Rust (`deflate64`, default feature)
    - **BZip2** (method `12`) — pure-Rust (`libbz2-rs-sys`, default feature)
    - **Zstd** (method `93`, multi-frame streaming) — (`zstd`, default feature)
  - Build with `--no-default-features` for a minimal `Stored`+`Deflate` CLI (all method IDs remain recognized by `inspect` and `plan`).

### Observability & CLI UX
- **Zero-Dependency Live ANSI Progress Bars** for `extract`, `resume`, and `verify` (overall %, reclaimed %, shrinking zip physical size, net overhead vs cap, free space vs floor, rolling MB/s, ETA, current entry + %, clean transient line clearing, non-TTY fallback).
- **Machine-Readable JSONL Stream (`--progress-json`)** for scripts, wrappers, and IDEs (pure JSONL on `stdout`, even if `--verbose` is passed).
- **Interactive Destructive Confirmation** on TTY runs when `--reclaim-archive` or `--stream-reclaim` is set (bypass with `-y` / `--yes`).
- **Accurate OS-Verified Final Telemetry** (`baseline_free_bytes`, `min_free_bytes_observed`, `final_free_bytes`, `peak_net_overhead_bytes`, `final_archive_physical_bytes`, `elapsed_secs`, plus I/O-bound throughput diagnostic hint).

---

## How It Works

### 1. Inward Block-Aligned Hole Punching

Standard hole punching can easily corrupt ZIP headers if executed naively. Unpackr enforces three structural barriers inside `ArchiveHolePuncher::punch_range_bounded`:

```text
[ Local Header ] [ Unaligned Prefix ] ... [ PUNCHED ALIGNED BLOCKS ] ... [ Unaligned Suffix ] [ Next Header ]
                 |<--- Sub-block --->|<=========== HOLE ============>|<---- Sub-block ----->|
                                     ^                              ^
                             R_start (Ceiling)              R_end (Floor)
```

For each entry (or streaming sub-range) spanning $[D_{\text{start}}, D_{\text{end}})$ on a volume with sparse unit $B$ (`4,096 B` on Linux `ext4`, `65,536 B` on Windows `NTFS`):

$$R_{\text{start}} = \left\lceil \frac{D_{\text{start}}}{B} \right\rceil \times B, \qquad R_{\text{end}} = \left\lfloor \frac{D_{\text{end}}}{B} \right\rfloor \times B$$

1. **Header & Tail Immortality:** Never punches before `entry.data_offset`, past `entry.data_end_offset()`, or into the **Central Directory / EOCD**.
2. **Read-Cursor Safety (`--stream-reclaim`):** Never punches past `confirmed_consumed - 1 MiB` (unread bytes held in caller buffers are excluded).
3. **Read-Only by Default:** Source archives are never modified unless you explicitly opt in with `--reclaim-archive`.

### 2. Crash-Safe Atomic State Machine

Unpackr maintains an atomic write-ahead manifest at `<destination>/.unpackr/manifest.json` (with `fsync` + Windows `PermissionDenied` retry rename and exclusive `flock` / `LockFileEx` destination lock):

```mermaid
stateDiagram-v2
    [*] --> Pending
    Pending --> Extracting: Streaming worker starts (persists guardrails)
    Extracting --> Extracted: Written to .<name>.unpackr_tmp_<pid>
    Extracted --> Verified: CRC-32 verified & atomic rename
    Verified --> Reclaimed: Inward aligned hole punched (--reclaim-archive)
    Extracting --> Failed: Decompression error / CRC mismatch / guardrail abort
    Failed --> Pending: unpackr resume --retry-failed
```

- **Guardrail Persistence:** `manifest.json` persists `stream_reclaim`, `min_free_bytes`, `max_disk_overhead`, `stream_reclaim_interval_bytes`, and per-entry `last_punched_offset` so `unpackr resume` inherits safety limits automatically.
- **Zero Half-Written Output Files:** Every entry streams into a hidden `.unpackr_tmp_<pid>` file and is atomically renamed only after full CRC-32 verification.

---

## Security Hardening

| Threat | Defense |
| :--- | :--- |
| **Zip Slip / Path Traversal** | Lexical & canonical root containment rejecting `..`, drive prefixes, and root escapes |
| **Symlink / NTFS Junction Poisoning** | Walks every ancestor checking `is_symlink()` and Windows `FILE_ATTRIBUTE_REPARSE_POINT` |
| **Manifest Tampering** | Case-insensitive rejection of `.unpackr/` path components (NTFS / APFS safe) |
| **Windows Device & ADS Attacks** | Rejects `CON`, `PRN`, `AUX`, `NUL`, `COM1-9`, `LPT1-9` (incl. trailing dots/spaces), `:`, `<>"\|?*`, and control chars |
| **Zip64 / Sentinel Spoofing** | Rejects unresolved `0xFFFFFFFF` fields missing Zip64 extra tag `0x0001`; checked `u64`/`i64` arithmetic everywhere |
| **Overlapping Stream Zip Bombs** | Detects Fifield overlapping compressed ranges; strictly refuses reclamation |
| **Privilege Escalation** | Strips UNIX `SUID`, `SGID`, sticky, and world-writable bits; rejects FIFOs/devices/sockets |
| **Encrypted Entries** | Detects general-purpose bit 0 upfront and fails cleanly before punching |
| **Resource Exhaustion (DoS)** | Tiered compression-ratio check (`--max-ratio`), `--max-total-size`, `--max-file-size`, `--max-entries` |

---

## Installation

### Pre-built Binaries (GitHub Releases)
Download from **[Releases](https://github.com/RahulKumar-007/Unpackr/releases)** (CI builds Linux GNU, Linux static musl, macOS Intel/ARM, and Windows MSVC):
- **Windows:** `unpackr-v<ver>-x86_64-pc-windows-msvc.zip` (GUI + CLI)
- **Linux Portable:** `unpackr-v<ver>-x86_64.AppImage`
- **Linux Static CLI:** `unpackr-cli-v<ver>-x86_64-unknown-linux-musl.tar.gz` (zero dynamic deps)
- **Debian / Ubuntu:** `unpackr_<ver>_amd64.deb`
- **Fedora / RHEL:** `unpackr-<ver>-1.x86_64.rpm`

### Package Managers
```bash
# Cargo (Crates.io)
cargo binstall unpackr     # fast pre-built download
cargo install unpackr      # compile from source

# Homebrew (macOS & Linux)
brew tap RahulKumar-007/tap && brew install unpackr

# Arch Linux (AUR)
yay -S unpackr-bin
```

### Build from Source
```bash
git clone https://github.com/RahulKumar-007/Unpackr.git
cd Unpackr

# Full build (GUI + CLI + Zstd + BZip2 + Deflate64)
cargo build --release

# Lean headless CLI (Stored + Deflate only)
cargo build --release --no-default-features
```

---

## Quick Start

```bash
# 1. Launch Native Desktop GUI (default with no args)
unpackr
unpackr ui archive.zip

# 2. Pre-flight check (100% read-only — tells you exact space needs & recommended command!)
unpackr plan large_archive.zip ./output_dir

# 3. Standard safe extraction (never modifies the archive)
unpackr extract archive.zip ./output_dir

# 4. Low-disk extraction (entry-level hole punching)
unpackr extract archive.zip ./output_dir --reclaim-archive

# 5. Extreme low-disk extraction (e.g. 200 GiB archive with 25 GiB free!)
unpackr extract huge_200gb.zip ./output_dir \
  --reclaim-archive \
  --stream-reclaim \
  --min-free-space 5GiB \
  --max-disk-overhead 20GiB \
  --delete-archive-after-verify

# 6. Resume an interrupted or crashed job (inherits persisted guardrails)
unpackr resume ./output_dir --reclaim-archive

# 7. Verify extracted files against manifest CRC-32 checksums (with live progress bar)
unpackr verify ./output_dir
```

---

## CLI Reference

| Command | Alias | Description |
| :--- | :---: | :--- |
| **`ui`** | `gui` | Launch the native desktop GUI (default if no subcommand is given) |
| **`plan`** | `p` | Read-only pre-flight feasibility report, codec/safety audit, and recommended command |
| **`extract`** | `x` | Extract archive with streaming CRC-32 verification and optional reclamation |
| **`resume`** | `r` | Resume an interrupted or crashed extraction job |
| **`inspect`** | `i` | Inspect Central Directory, offsets, codecs, and overlap safety |
| **`status`** | `s` | Show job progress, verified counts, and disk savings |
| **`verify`** | `v` | Audit extracted files on disk against manifest CRC-32 checksums (live progress) |
| **`cancel`** | `c` | Cancel an interrupted job and clean temporary staging files |
| **`bench`** | `b` | Run comparative peak-storage benchmarks (synthetic or user archive) |
| **`completions`** | — | Generate shell autocompletions (`bash`, `zsh`, `fish`, `powershell`) |

### Key Flags for `extract` & `resume`

| Flag | Default | Description |
| :--- | :---: | :--- |
| `-r, --reclaim-archive` | off | Enable progressive in-place hole punching |
| `--stream-reclaim` | off | Opt-in mid-entry hole punching via `AsyncPunchWorker` (requires `--reclaim-archive`) |
| `--stream-reclaim-interval <SIZE>` | `32MiB` | Interval between mid-entry punches (human sizes: `128MiB`, `256MB`, etc.) |
| `--min-free-space, --min-free-bytes <SIZE>` | none | Hard minimum free-space floor (e.g. `5GiB`) |
| `--max-disk-overhead <SIZE>` | none | Maximum allowed net free-space decrease (e.g. `20GiB`) |
| `--io-buffer-size <SIZE>` | `4MiB` | Streaming I/O buffer size (clamped `64KiB..=64MiB`) |
| `--entry-order <ORDER>` | `offset` | `offset`, `smallest-first`, or `best-ratio` |
| `--delete-archive-after-verify` | off | Run full CRC-32 verify after extract; delete archive only on `0` failures & `0` skipped |
| `--allow-sleep` | off | Allow OS sleep during long extractions (inhibited by default on Windows) |
| `-y, --yes` | off | Skip interactive confirmation prompt for destructive reclamation modes |
| `--progress-json` | off | Stream throttled JSONL progress events (plus `complete`) to `stdout` |
| `-j, --json` | off | Machine-readable JSON summary output |
| `-q, --quiet` | off | Suppress progress bar output |
| `-c, --collision <POLICY>` | `fail` | `fail`, `skip`, `overwrite`, or `rename` |
| `-s, --no-sparse` | off | Disable sparse zero-block output detection |
| `-m, --max-ratio <FLOAT>` | `100.0` | Maximum allowed compression expansion ratio |
| `--max-total-size` / `--max-file-size` / `--max-entries` | — | Configurable DoS resource limits |

---

## Benchmarks

### Linux (`ext4`, NVMe SSD, Kernel 6.8)

| Metric | `unzip` (Standard) | Unpackr (default) | Unpackr (`--reclaim-archive`) |
| :--- | :---: | :---: | :---: |
| **Archive / Extracted Size** | 20.00 MB / 20.00 MB | 20.00 MB / 20.00 MB | 20.00 MB / 20.00 MB |
| **Peak Storage Footprint** | 41.95 MB | 41.95 MB | **25.19 MB (`40.0%` saved)** |
| **Final Archive Physical Size** | 20.00 MB | 20.00 MB | **0.05 MB (`99.7%` reclaimed)** |
| **Throughput** | ~280 MB/s | ~390 MB/s | **~348 MB/s** |
| **Integrity** | 100% | 100% | **100% byte-for-byte verified** |

Reproduce anytime without modifying your archive:
```bash
unpackr bench                        # synthetic workload
unpackr bench /path/to/archive.zip   # your own archive (read-only copy)
```

---

## License

Dual-licensed under either:
- **MIT License** ([LICENSE-MIT](LICENSE-MIT))
- **Apache License, Version 2.0** ([LICENSE-APACHE](LICENSE-APACHE))

at your option.
