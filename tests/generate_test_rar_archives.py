#!/usr/bin/env python3
"""
Deterministic RAR test-fixture generator for Unpackr.

Generates real RAR5 archives using local ``rar`` (verified against ``unrar`` and,
where supported by the host ``7z`` build, ``7z``), plus optional/synthetic stored
container fixtures created strictly from publicly documented RAR4/RAR5 header
framing (zero proprietary compression/decompression logic and zero UnRAR code).

Notes:
- ``rar 7.00`` removed ``-ma4``, so real fixtures produced by ``rar`` are RAR5 only.
- Helper functions :func:`build_synthetic_rar5_stored_archive` and
  :func:`build_synthetic_rar4_stored_archive` build minimal stored (method 0)
  archives using only stdlib ``struct``/``zlib`` so tests can cover RAR4 magic/
  extraction and RAR5 path-traversal (``../../etc/passwd``) without needing an
  older ``rar`` binary or violating any license.
- Ubuntu/Debian ``7z 23.01`` builds often omit the non-free RAR5 decompression
  codec and return ``Unsupported Method`` on ``-m3``/``-m5`` entries (and
  ``Data Error`` on Unix symlink entries). Verification therefore treats
  ``unrar t`` as authoritative for all real archives, runs ``7z t`` on stored
  entries, and runs ``7z l`` as a container-metadata cross-check where parseable.
- Encrypted archives (``-p``/``-hp``) carry a random RAR5 salt and recovery-record
  archives (``-rr``) include per-run metadata inside the ``RR`` block, so those
  three fixtures vary across runs; all other fixtures are byte-deterministic
  (fixed SHA-256 counter payloads, fixed file mtimes, ``-cfg-``, ``-mt1``, sorted paths).
- Generated binary archives must NOT be committed to git.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib
from typing import Any

RAR4_SIGNATURE = b"Rar!\x1a\x07\x00"
RAR5_SIGNATURE = b"Rar!\x1a\x07\x01\x00"

# Fixed Unix timestamp (2025-01-15T12:00:00Z) for deterministic mtimes.
FIXED_MTIME = 1736942400
TEST_PASSWORD = "TestPass123"

# RAR5 header types (RARLAB public technical specification).
RAR5_HDR_MAIN = 1
RAR5_HDR_FILE = 2
RAR5_HDR_SERVICE = 3
RAR5_HDR_CRYPT = 4
RAR5_HDR_ENDARC = 5

# RAR5 common header flags.
RAR5_HFL_EXTRA = 0x0001
RAR5_HFL_DATA = 0x0002

# RAR5 main archive flags.
RAR5_MHFL_VOLUME = 0x0001
RAR5_MHFL_SOLID = 0x0004

# RAR5 file/service flags.
RAR5_FHFL_DIRECTORY = 0x0001
RAR5_FHFL_CRC32 = 0x0004
RAR5_FHFL_UNPUNKNOWN = 0x0008

# RAR5 host OS values.
RAR5_HOST_OS_UNIX = 1

# RAR4 header types (publicly documented container framing).
RAR4_TYPE_MAIN = 0x73
RAR4_TYPE_FILE = 0x74
RAR4_TYPE_ENDARC = 0x7B

# RAR4 flags.
RAR4_LONG_BLOCK = 0x8000
RAR4_FILE_LARGE = 0x0100
RAR4_METHOD_STORE = 0x30
RAR4_OS_UNIX = 3


@dataclasses.dataclass(frozen=True)
class Rar5Block:
    """Parsed metadata for a single RAR5 block header."""

    offset: int
    header_crc_offset: int
    header_crc: int
    header_size_offset: int
    header_end: int
    header_type: int
    header_flags: int
    data_offset: int
    data_size: int
    entry_name: str | None = None
    is_solid: bool = False
    is_volume: bool = False
    is_directory: bool = False
    crc_valid: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "offset": self.offset,
            "header_end": self.header_end,
            "header_type": self.header_type,
            "header_flags": f"0x{self.header_flags:04x}",
            "data_offset": self.data_offset,
            "data_size": self.data_size,
            "data_end": self.data_offset + self.data_size,
            "entry_name": self.entry_name,
            "is_directory": self.is_directory,
            "crc_valid": self.crc_valid,
        }


# ---------------------------------------------------------------------------
# Deterministic payload builders
# ---------------------------------------------------------------------------


def deterministic_bytes(seed: str, length: int) -> bytes:
    """Return ``length`` deterministic pseudo-random bytes via SHA-256 counter mode."""
    if length < 0:
        raise ValueError("length must be non-negative")
    out = bytearray()
    counter = 0
    prefix = seed.encode("utf-8") + b":"
    while len(out) < length:
        out.extend(hashlib.sha256(prefix + str(counter).encode("ascii")).digest())
        counter += 1
    return bytes(out[:length])


def make_compressible_text(seed: str, target_bytes: int) -> bytes:
    """Generate deterministic structured log/report text that compresses well."""
    lines: list[str] = []
    size = 0
    idx = 0
    while size < target_bytes:
        line = (
            f"[{seed}] row={idx:06d} status=OK region=us-central "
            f"component=extractor message=\"streaming chunk verified cleanly\"\n"
        )
        lines.append(line)
        size += len(line)
        idx += 1
    return "".join(lines).encode("utf-8")[:target_bytes]


def make_semi_compressible_bytes(seed: str, total_bytes: int) -> bytes:
    """Generate mixed 4 KiB incompressible + 2 KiB repetitive chunks.

    Compresses genuinely under RAR5 ``-m3`` (rather than auto-storing as ``-m0``)
    while retaining a packed size well above 128 KiB for multi-block hole punching.
    """
    out = bytearray()
    chunk_idx = 0
    rep_block = b"UNPACKR_SEMI_COMPRESSIBLE_PATTERN_0123456789ABCDEF\n" * 40
    while len(out) < total_bytes:
        out.extend(deterministic_bytes(f"{seed}:rnd:{chunk_idx}", 4096))
        out.extend(rep_block[:2048])
        chunk_idx += 1
    return bytes(out[:total_bytes])


def make_sparse_payload(total_bytes: int = 1024 * 1024) -> bytes:
    """Generate a 1 MiB payload with large contiguous zero runs for SparseWriter."""
    if total_bytes < 64 * 1024:
        raise ValueError("total_bytes must be at least 64 KiB")
    buf = bytearray(total_bytes)
    buf[0:4096] = deterministic_bytes("sparse-head", 4096)
    mid = total_bytes // 2
    buf[mid : mid + 4096] = deterministic_bytes("sparse-mid", 4096)
    buf[-4096:] = deterministic_bytes("sparse-tail", 4096)
    return bytes(buf)


def set_fixed_mtime_recursive(root: Path) -> None:
    """Normalize file/directory mtimes inside ``root`` (never following symlinks)."""
    for dirpath, dirnames, filenames in os.walk(root, topdown=False, followlinks=False):
        dp = Path(dirpath)
        for name in filenames:
            p = dp / name
            if p.is_symlink():
                try:
                    os.utime(p, (FIXED_MTIME, FIXED_MTIME), follow_symlinks=False)
                except (NotImplementedError, OSError):
                    pass
            else:
                os.utime(p, (FIXED_MTIME, FIXED_MTIME))
        for name in dirnames:
            p = dp / name
            if p.is_symlink():
                try:
                    os.utime(p, (FIXED_MTIME, FIXED_MTIME), follow_symlinks=False)
                except (NotImplementedError, OSError):
                    pass
            else:
                os.utime(p, (FIXED_MTIME, FIXED_MTIME))
    os.utime(root, (FIXED_MTIME, FIXED_MTIME))


def write_staged_file(src_root: Path, rel_path: str, content: bytes, mode: int = 0o644) -> None:
    """Write a staged regular file and apply deterministic permissions."""
    target = src_root / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(content)
    os.chmod(target, mode)


def collect_expected_entries(src_root: Path) -> list[dict[str, Any]]:
    """Build deterministic manifest entry records for everything staged in ``src_root``."""
    entries: list[dict[str, Any]] = []
    for dirpath, dirnames, filenames in os.walk(src_root, followlinks=False):
        dp = Path(dirpath)
        dirnames.sort()
        filenames.sort()
        for name in dirnames:
            p = dp / name
            rel = p.relative_to(src_root).as_posix()
            if p.is_symlink():
                target = os.readlink(p)
                entries.append(
                    {
                        "path": rel,
                        "type": "symlink",
                        "symlink_target": target,
                        "is_escaping_symlink": is_escaping_symlink(rel, target),
                    }
                )
            else:
                entries.append({"path": rel + "/", "type": "directory", "size": 0})
        for name in filenames:
            p = dp / name
            rel = p.relative_to(src_root).as_posix()
            if p.is_symlink():
                target = os.readlink(p)
                entries.append(
                    {
                        "path": rel,
                        "type": "symlink",
                        "symlink_target": target,
                        "is_escaping_symlink": is_escaping_symlink(rel, target),
                    }
                )
            else:
                data = p.read_bytes()
                entries.append(
                    {
                        "path": rel,
                        "type": "file",
                        "size": len(data),
                        "crc32": f"{zlib.crc32(data) & 0xFFFFFFFF:08x}",
                        "sha256": hashlib.sha256(data).hexdigest(),
                    }
                )
    entries.sort(key=lambda item: item["path"])
    return entries


def is_escaping_symlink(link_rel_path: str, target: str) -> bool:
    """Return True if a symlink target escapes the archive root directory."""
    if target.startswith("/"):
        return True
    parts = [p for p in Path(link_rel_path).parent.parts if p not in ("", ".")]
    for seg in Path(target).parts:
        if seg in ("", "."):
            continue
        if seg == "..":
            if not parts:
                return True
            parts.pop()
        else:
            parts.append(seg)
    return False


def list_relative_inputs(src_root: Path) -> list[str]:
    """Return sorted relative file and directory paths for explicit ``rar a -r-`` invocation."""
    paths: list[str] = []
    for dirpath, dirnames, filenames in os.walk(src_root, followlinks=False):
        dp = Path(dirpath)
        dirnames.sort()
        filenames.sort()
        for name in dirnames:
            p = dp / name
            paths.append(p.relative_to(src_root).as_posix())
        for name in filenames:
            p = dp / name
            paths.append(p.relative_to(src_root).as_posix())
    paths.sort()
    return paths


# ---------------------------------------------------------------------------
# Pure-Python RAR5 varint + block-header scanner (public format spec)
# ---------------------------------------------------------------------------


def encode_vint(value: int) -> bytes:
    """Encode a non-negative integer as a RAR5 little-endian base-128 varint."""
    if value < 0:
        raise ValueError("varint value must be non-negative")
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def decode_vint(data: bytes, offset: int) -> tuple[int, int]:
    """Decode a RAR5 varint starting at ``offset``; returns ``(value, next_offset)``."""
    value = 0
    shift = 0
    idx = offset
    for _ in range(10):
        if idx >= len(data):
            raise ValueError(f"truncated RAR5 varint at offset {offset}")
        b = data[idx]
        idx += 1
        value |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return value, idx
        shift += 7
    raise ValueError(f"RAR5 varint exceeds 10 bytes at offset {offset}")


def scan_rar5_blocks(data: bytes) -> list[Rar5Block]:
    """Parse RAR5 block headers strictly for fixture inspection and fault injection."""
    if not data.startswith(RAR5_SIGNATURE):
        raise ValueError("data does not start with RAR5 signature")
    pos = len(RAR5_SIGNATURE)
    blocks: list[Rar5Block] = []
    while pos < len(data):
        if pos + 5 > len(data):
            raise ValueError(f"truncated RAR5 block header at offset {pos}")
        header_crc_offset = pos
        stored_crc = struct.unpack_from("<I", data, pos)[0]
        header_size_offset = pos + 4
        header_size, body_start = decode_vint(data, header_size_offset)
        header_end = body_start + header_size
        if header_end > len(data):
            raise ValueError(
                f"RAR5 block header at {pos} extends past EOF ({header_end} > {len(data)})"
            )
        computed_crc = zlib.crc32(data[header_size_offset:header_end]) & 0xFFFFFFFF
        crc_valid = stored_crc == computed_crc

        cur = body_start
        header_type, cur = decode_vint(data, cur)
        header_flags, cur = decode_vint(data, cur)
        if header_flags & RAR5_HFL_EXTRA:
            _extra_size, cur = decode_vint(data, cur)
        data_size = 0
        if header_flags & RAR5_HFL_DATA:
            data_size, cur = decode_vint(data, cur)

        is_solid = False
        is_volume = False
        is_directory = False
        entry_name: str | None = None

        if header_type == RAR5_HDR_MAIN:
            archive_flags, cur = decode_vint(data, cur)
            is_volume = bool(archive_flags & RAR5_MHFL_VOLUME)
            is_solid = bool(archive_flags & RAR5_MHFL_SOLID)
        elif header_type in (RAR5_HDR_FILE, RAR5_HDR_SERVICE):
            file_flags, cur = decode_vint(data, cur)
            is_directory = bool(file_flags & RAR5_FHFL_DIRECTORY)
            _unpacked_size, cur = decode_vint(data, cur)
            _attributes, cur = decode_vint(data, cur)
            if file_flags & 0x0002:  # FHFL_UTIME
                cur += 4
            if file_flags & RAR5_FHFL_CRC32:
                cur += 4
            _comp_info, cur = decode_vint(data, cur)
            _host_os, cur = decode_vint(data, cur)
            name_len, cur = decode_vint(data, cur)
            if cur + name_len <= header_end:
                entry_name = data[cur : cur + name_len].decode("utf-8", errors="replace")

        data_offset = header_end
        if data_offset + data_size > len(data):
            raise ValueError(
                f"RAR5 block payload at {data_offset} extends past EOF "
                f"({data_offset + data_size} > {len(data)})"
            )

        blocks.append(
            Rar5Block(
                offset=pos,
                header_crc_offset=header_crc_offset,
                header_crc=stored_crc,
                header_size_offset=header_size_offset,
                header_end=header_end,
                header_type=header_type,
                header_flags=header_flags,
                data_offset=data_offset,
                data_size=data_size,
                entry_name=entry_name,
                is_solid=is_solid,
                is_volume=is_volume,
                is_directory=is_directory,
                crc_valid=crc_valid,
            )
        )
        pos = data_offset + data_size
        # After an encryption header (-hp), all subsequent block headers are
        # encrypted; stop scanning cleanly so callers see has_encrypted_headers.
        if header_type in (RAR5_HDR_ENDARC, RAR5_HDR_CRYPT):
            break
    return blocks


def summarize_rar5_structure(path: Path) -> dict[str, Any]:
    """Summarize RAR5 block structure for manifest recording and assertions."""
    blocks = scan_rar5_blocks(path.read_bytes())
    main_block = next((b for b in blocks if b.header_type == RAR5_HDR_MAIN), None)
    file_blocks = [b for b in blocks if b.header_type == RAR5_HDR_FILE]
    service_blocks = [b for b in blocks if b.header_type == RAR5_HDR_SERVICE]
    end_blocks = [b for b in blocks if b.header_type == RAR5_HDR_ENDARC]
    last_file_end = max((b.data_offset + b.data_size for b in file_blocks), default=0)
    return {
        "all_header_crcs_valid": all(b.crc_valid for b in blocks),
        "is_solid": bool(main_block and main_block.is_solid),
        "is_volume": bool(main_block and main_block.is_volume),
        "has_encrypted_headers": any(b.header_type == RAR5_HDR_CRYPT for b in blocks),
        "file_block_count": len(file_blocks),
        "service_blocks": [
            {
                "name": b.entry_name,
                "offset": b.offset,
                "data_offset": b.data_offset,
                "data_size": b.data_size,
                "after_all_file_payloads": b.offset >= last_file_end,
            }
            for b in service_blocks
        ],
        "has_end_block": bool(end_blocks),
        "last_file_payload_end": last_file_end,
    }


# ---------------------------------------------------------------------------
# Synthetic stored RAR5 / RAR4 builders (public header framing only)
# ---------------------------------------------------------------------------


def _wrap_rar5_block(body: bytes) -> bytes:
    """Wrap a RAR5 header body with ``header_crc32`` and ``header_size`` vint."""
    size_vint = encode_vint(len(body))
    crc_input = size_vint + body
    crc = zlib.crc32(crc_input) & 0xFFFFFFFF
    return struct.pack("<I", crc) + crc_input


def build_synthetic_rar5_stored_archive(
    entries: list[tuple[str, bytes]],
    *,
    is_solid: bool = False,
) -> bytes:
    """Synthesize a minimal stored (method 0) RAR5 archive from public header specs.

    This is useful for tests that need entry names real ``rar`` refuses to emit,
    such as path-traversal names like ``../../etc/passwd``. No compression or
    decompression algorithm code is involved — payloads are stored verbatim.
    """
    chunks = [RAR5_SIGNATURE]

    # Main archive header (type=1, flags=0, archive_flags).
    archive_flags = RAR5_MHFL_SOLID if is_solid else 0
    main_body = encode_vint(RAR5_HDR_MAIN) + encode_vint(0) + encode_vint(archive_flags)
    chunks.append(_wrap_rar5_block(main_body))

    for name, payload in entries:
        name_bytes = name.encode("utf-8")
        hdr_flags = RAR5_HFL_DATA if payload else 0
        file_flags = RAR5_FHFL_CRC32
        crc32_val = zlib.crc32(payload) & 0xFFFFFFFF
        # comp_info=0 => version 5.0 (bits 0..5 = 0), method 0 = store (bits 7..9 = 0),
        # minimum dictionary (bits 10..13 = 0).
        file_body = (
            encode_vint(RAR5_HDR_FILE)
            + encode_vint(hdr_flags)
            + (encode_vint(len(payload)) if payload else b"")
            + encode_vint(file_flags)
            + encode_vint(len(payload))
            + encode_vint(0o100644)
            + struct.pack("<I", crc32_val)
            + encode_vint(0)  # compression info: v50, method=0 (store)
            + encode_vint(RAR5_HOST_OS_UNIX)
            + encode_vint(len(name_bytes))
            + name_bytes
        )
        chunks.append(_wrap_rar5_block(file_body))
        if payload:
            chunks.append(payload)

    # End-of-archive header (type=5, flags=0, end_flags=0).
    end_body = encode_vint(RAR5_HDR_ENDARC) + encode_vint(0) + encode_vint(0)
    chunks.append(_wrap_rar5_block(end_body))
    return b"".join(chunks)


def _wrap_rar4_block(block_type: int, flags: int, rest: bytes) -> bytes:
    """Wrap a RAR4 header block with its 16-bit truncated CRC-32 header checksum."""
    head_size = 7 + len(rest)
    partial = struct.pack("<BHH", block_type, flags, head_size) + rest
    head_crc = zlib.crc32(partial) & 0xFFFF
    return struct.pack("<H", head_crc) + partial


def build_synthetic_rar4_stored_archive(entries: list[tuple[str, bytes]]) -> bytes:
    """Synthesize a minimal stored (method 0x30) RAR4 archive from public header specs.

    Local ``rar 7.00`` removed ``-ma4``, so this helper lets tests exercise RAR4
    magic-byte detection, header inspection, and stored extraction cleanly using
    only Python stdlib framing (zero compression/decompression or UnRAR code).
    """
    chunks = [RAR4_SIGNATURE]

    # Main archive header (0x73): reserved1 (u16) + reserved2 (u32).
    chunks.append(_wrap_rar4_block(RAR4_TYPE_MAIN, 0, struct.pack("<HI", 0, 0)))

    # Fixed MS-DOS timestamp for 2025-01-15 12:00:00.
    dos_time = ((2025 - 1980) << 25) | (1 << 21) | (15 << 16) | (12 << 11)

    for name, payload in entries:
        name_bytes = name.encode("ascii")
        crc32_val = zlib.crc32(payload) & 0xFFFFFFFF
        size = len(payload)
        # File header flags: LONG_BLOCK (0x8000) signals trailing PACK_SIZE payload;
        # version 20 (0x14), method 0x30 (store), Unix OS (3), mode 0o100644.
        flags = RAR4_LONG_BLOCK
        rest = (
            struct.pack(
                "<IIBI IBBHI".replace(" ", ""),
                size,  # PACK_SIZE
                size,  # UNP_SIZE
                RAR4_OS_UNIX,  # HOST_OS
                crc32_val,  # FILE_CRC
                dos_time,  # FTIME
                20,  # UNP_VER
                RAR4_METHOD_STORE,  # METHOD ('0' = store)
                len(name_bytes),  # NAME_SIZE
                0o100644,  # ATTR
            )
            + name_bytes
        )
        chunks.append(_wrap_rar4_block(RAR4_TYPE_FILE, flags, rest))
        if payload:
            chunks.append(payload)

    # End-of-archive marker (0x7B): classic fixed 7-byte block.
    chunks.append(_wrap_rar4_block(RAR4_TYPE_ENDARC, 0x4000, b""))
    return b"".join(chunks)


# ---------------------------------------------------------------------------
# External tool wrappers and verification oracles
# ---------------------------------------------------------------------------


def run_cmd(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    """Run a subprocess capturing UTF-8 output."""
    proc = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd is not None else None,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"command failed (rc={proc.returncode}): {' '.join(cmd)}\n"
            f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        )
    return proc


def detect_tool_version(cmd: list[str]) -> str | None:
    """Return the first non-empty version banner line for a CLI tool, or None."""
    if shutil.which(cmd[0]) is None:
        return None
    proc = run_cmd(cmd, check=False)
    for line in (proc.stdout + "\n" + proc.stderr).splitlines():
        stripped = line.strip()
        if stripped:
            return stripped
    return None


def run_rar_create(
    archive_path: Path,
    src_root: Path,
    flags: list[str],
    *,
    include_paths: list[str] | None = None,
) -> None:
    """Invoke local ``rar`` deterministically on staged files inside ``src_root``."""
    items = include_paths if include_paths is not None else list_relative_inputs(src_root)
    # Remove any prior matching archive or multi-volume parts before creation.
    if archive_path.exists():
        archive_path.unlink()
    stem = archive_path.stem
    for leftover in archive_path.parent.glob(f"{stem}.part*.rar"):
        leftover.unlink()

    cmd = [
        "rar",
        "a",
        "-cfg-",
        "-ma5",
        "-r-",
        "-tsm",
        "-mt1",
        "-idq",
        "-y",
        *flags,
        str(archive_path),
        "--",
        *items,
    ]
    run_cmd(cmd, cwd=src_root, check=True)


def verify_with_unrar(
    archive_path: Path,
    *,
    expect_ok: bool = True,
    password: str | None = None,
) -> dict[str, Any]:
    """Run ``unrar t`` and optionally inspect ``unrar lta``."""
    pw_switch = f"-p{password}" if password is not None else "-p-"
    proc = run_cmd(["unrar", "t", "-y", pw_switch, str(archive_path)], check=False)
    passed = proc.returncode == 0
    if expect_ok and not passed:
        raise RuntimeError(
            f"unrar t failed unexpectedly for {archive_path.name} (rc={proc.returncode}):\n"
            f"{proc.stdout}\n{proc.stderr}"
        )
    if not expect_ok and passed:
        raise RuntimeError(
            f"unrar t passed unexpectedly for negative fixture {archive_path.name}"
        )
    return {
        "command": "unrar t",
        "returncode": proc.returncode,
        "expected_ok": expect_ok,
        "ok": passed == expect_ok,
    }


def verify_with_7z(
    archive_path: Path,
    *,
    mode: str,
    password: str | None = None,
) -> dict[str, Any]:
    """Cross-check a fixture using ``7z t`` or ``7z l`` depending on codec support."""
    if shutil.which("7z") is None:
        return {"command": None, "status": "unavailable"}

    pw_args = [f"-p{password}"] if password is not None else ["-p-"]
    if mode == "skip":
        return {"command": None, "status": "skipped"}

    if mode == "test":
        proc = run_cmd(["7z", "t", "-y", *pw_args, str(archive_path)], check=False)
        if proc.returncode != 0:
            raise RuntimeError(
                f"7z t failed unexpectedly for {archive_path.name} (rc={proc.returncode}):\n"
                f"{proc.stdout}\n{proc.stderr}"
            )
        return {"command": "7z t", "returncode": proc.returncode, "ok": True}

    if mode == "list":
        proc = run_cmd(["7z", "l", "-y", *pw_args, str(archive_path)], check=False)
        if proc.returncode != 0:
            raise RuntimeError(
                f"7z l failed unexpectedly for {archive_path.name} (rc={proc.returncode}):\n"
                f"{proc.stdout}\n{proc.stderr}"
            )
        return {
            "command": "7z l",
            "returncode": proc.returncode,
            "ok": True,
            "note": "7z t skipped where host 7z omits RAR5 compression codec or rejects Unix symlinks",
        }

    raise ValueError(f"unknown 7z verification mode: {mode}")


def inspect_unrar_lta(archive_path: Path, password: str | None = None) -> str:
    """Return full ``unrar lta`` technical listing output."""
    pw_switch = f"-p{password}" if password is not None else "-p-"
    proc = run_cmd(["unrar", "lta", pw_switch, str(archive_path)], check=True)
    return proc.stdout


def parse_symlink_targets(lta_text: str) -> dict[str, str]:
    """Extract ``{entry_name: target}`` pairs for Unix symlinks from ``unrar lta``."""
    targets: dict[str, str] = {}
    current_name: str | None = None
    for line in lta_text.splitlines():
        m_name = re.match(r"^\s*Name:\s*(.+)$", line)
        if m_name:
            current_name = m_name.group(1)
            continue
        m_target = re.match(r"^\s*Target:\s*(.+)$", line)
        if m_target and current_name is not None:
            targets[current_name] = m_target.group(1)
    return targets


def parse_entry_methods_and_sizes(lta_text: str) -> dict[str, dict[str, Any]]:
    """Extract per-entry size, packed size, and method string from ``unrar lta``."""
    parsed: dict[str, dict[str, Any]] = {}
    current_name: str | None = None
    for line in lta_text.splitlines():
        stripped = line.strip()
        if stripped.startswith("Name:"):
            current_name = stripped.split(":", 1)[1].strip()
            parsed[current_name] = {}
        elif current_name is not None:
            if stripped.startswith("Type:"):
                parsed[current_name]["type"] = stripped.split(":", 1)[1].strip()
            elif stripped.startswith("Size:"):
                parsed[current_name]["size"] = int(stripped.split(":", 1)[1].strip())
            elif stripped.startswith("Packed size:"):
                parsed[current_name]["packed_size"] = int(stripped.split(":", 1)[1].strip())
            elif stripped.startswith("Compression:"):
                parsed[current_name]["compression"] = stripped.split(":", 1)[1].strip()
            elif stripped.startswith("BLAKE2:"):
                parsed[current_name]["blake2"] = stripped.split(":", 1)[1].strip()
            elif stripped.startswith("CRC32:"):
                parsed[current_name]["crc32"] = stripped.split(":", 1)[1].strip()
    return parsed


def file_digest_meta(path: Path) -> dict[str, Any]:
    """Return file size, SHA-256, and unsigned CRC-32 for a generated archive file."""
    data = path.read_bytes()
    return {
        "filename": path.name,
        "size": len(data),
        "crc32": f"{zlib.crc32(data) & 0xFFFFFFFF:08x}",
        "sha256": hashlib.sha256(data).hexdigest(),
    }


# ---------------------------------------------------------------------------
# Fixture generation pipeline
# ---------------------------------------------------------------------------


def clean_output_dir(output_dir: Path) -> None:
    """Ensure ``output_dir`` exists and remove stale fixtures produced by this script."""
    output_dir.mkdir(parents=True, exist_ok=True)
    known_patterns = [
        "valid_*.rar",
        "encrypted_*.rar",
        "multivol.part*.rar",
        "corrupted_*.rar",
        "truncated.rar",
        "misnamed_rar.zip",
        "synthetic_*.rar",
        "manifest.json",
    ]
    for pattern in known_patterns:
        for path in output_dir.glob(pattern):
            if path.is_file():
                path.unlink()


def generate_fixtures(output_dir: Path, *, verify: bool = True) -> dict[str, Any]:
    """Generate the full suite of RAR test fixtures and emit ``manifest.json``."""
    if shutil.which("rar") is None:
        raise RuntimeError("required tool 'rar' not found on PATH")
    if verify and shutil.which("unrar") is None:
        raise RuntimeError("required oracle tool 'unrar' not found on PATH (pass --skip-verify to bypass)")

    output_dir = output_dir.resolve()
    clean_output_dir(output_dir)

    tools = {
        "rar": detect_tool_version(["rar", "iver"]) or detect_tool_version(["rar"]),
        "unrar": detect_tool_version(["unrar"]),
        "7z": detect_tool_version(["7z"]),
    }

    fixtures_meta: dict[str, dict[str, Any]] = {}

    with tempfile.TemporaryDirectory(prefix="unpackr_rar_stage_") as td:
        stage_root = Path(td)

        def new_stage(name: str) -> Path:
            d = stage_root / name
            d.mkdir(parents=True, exist_ok=True)
            return d

        # 1. valid_stored.rar (-m0, -s-, dirs, empty file, nested subdirs, UTF-8/Unicode filenames)
        src = new_stage("stored")
        write_staged_file(src, "plain.txt", b"Stored plain UTF-8 text entry for Unpackr.\n" * 40)
        write_staged_file(src, "empty.dat", b"")
        (src / "empty_dir").mkdir()
        write_staged_file(src, "nested/sub/info.txt", b"Nested subdirectory payload.\n" * 16)
        write_staged_file(
            src,
            "unicode/café_日本語_🚀.txt",
            "Unicode filename & content: café, naïve, 日本語, Ελληνικά, 🚀\n".encode("utf-8"),
        )
        set_fixed_mtime_recursive(src)
        arc = output_dir / "valid_stored.rar"
        flags = ["-m0", "-s-"]
        run_rar_create(arc, src, flags)
        structure = summarize_rar5_structure(arc)
        oracles: dict[str, Any] = {}
        if verify:
            oracles["unrar"] = verify_with_unrar(arc, expect_ok=True)
            oracles["7z"] = verify_with_7z(arc, mode="test")
        fixtures_meta[arc.name] = {
            **file_digest_meta(arc),
            "format": "rar5",
            "category": "valid",
            "deterministic": True,
            "rar_flags": flags,
            "description": "Stored (-m0) non-solid RAR5 with empty file, empty dir, nested dirs, and UTF-8 filenames.",
            "structure": structure,
            "expected_entries": collect_expected_entries(src),
            "oracles": oracles,
        }

        # 2. valid_compressed.rar (-m3, -s-, mixed compressible/incompressible, >128 KiB files)
        src = new_stage("compressed")
        write_staged_file(src, "docs/report.txt", make_compressible_text("report", 192 * 1024))
        write_staged_file(
            src,
            "data/mixed_semi_compressible.bin",
            make_semi_compressible_bytes("mixed", 260 * 1024),
        )
        write_staged_file(
            src,
            "assets/random_192k.bin",
            deterministic_bytes("comp-random-192k", 192 * 1024),
        )
        write_staged_file(src, "empty.dat", b"")
        (src / "empty_dir").mkdir()
        set_fixed_mtime_recursive(src)
        arc = output_dir / "valid_compressed.rar"
        flags = ["-m3", "-s-"]
        run_rar_create(arc, src, flags)
        structure = summarize_rar5_structure(arc)
        oracles = {}
        if verify:
            oracles["unrar"] = verify_with_unrar(arc, expect_ok=True)
            oracles["7z"] = verify_with_7z(arc, mode="list")
            lta_entries = parse_entry_methods_and_sizes(inspect_unrar_lta(arc))
            mixed = lta_entries.get("data/mixed_semi_compressible.bin", {})
            if mixed.get("packed_size", 0) <= 128 * 1024:
                raise RuntimeError(
                    f"expected mixed_semi_compressible.bin packed size > 128 KiB, got {mixed}"
                )
            if "-m3" not in mixed.get("compression", ""):
                raise RuntimeError(
                    f"expected mixed_semi_compressible.bin to stay compressed (-m3), got {mixed}"
                )
            rand_entry = lta_entries.get("assets/random_192k.bin", {})
            if rand_entry.get("packed_size", 0) <= 128 * 1024:
                raise RuntimeError(
                    f"expected random_192k.bin packed size > 128 KiB, got {rand_entry}"
                )
        fixtures_meta[arc.name] = {
            **file_digest_meta(arc),
            "format": "rar5",
            "category": "valid",
            "deterministic": True,
            "rar_flags": flags,
            "description": (
                "Compressed (-m3) non-solid RAR5 with >128 KiB compressible, semi-compressible "
                "(packed >128 KiB with -m3), and incompressible entries for hole-punch testing."
            ),
            "structure": structure,
            "expected_entries": collect_expected_entries(src),
            "oracles": oracles,
        }

        # 3. valid_with_qo_and_rr.rar (-qo+, -rr5, -s-)
        src = new_stage("qo_rr")
        write_staged_file(src, "payload/alpha.txt", make_compressible_text("qorr-alpha", 48 * 1024))
        write_staged_file(src, "payload/blob.bin", deterministic_bytes("qorr-blob", 140 * 1024))
        set_fixed_mtime_recursive(src)
        arc = output_dir / "valid_with_qo_and_rr.rar"
        flags = ["-m3", "-s-", "-qo+", "-rr5"]
        run_rar_create(arc, src, flags)
        structure = summarize_rar5_structure(arc)
        svc_names = {s["name"] for s in structure["service_blocks"]}
        if not {"QO", "RR"}.issubset(svc_names):
            raise RuntimeError(f"expected QO and RR service blocks, got {svc_names}")
        if not all(s["after_all_file_payloads"] for s in structure["service_blocks"]):
            raise RuntimeError(
                f"expected QO/RR service blocks after all file payloads: {structure['service_blocks']}"
            )
        oracles = {}
        if verify:
            oracles["unrar"] = verify_with_unrar(arc, expect_ok=True)
            oracles["7z"] = verify_with_7z(arc, mode="list")
        fixtures_meta[arc.name] = {
            **file_digest_meta(arc),
            "format": "rar5",
            "category": "valid",
            "deterministic": False,
            "deterministic_note": "File payloads and QO are identical, but rar writes per-run metadata into the RR block.",
            "rar_flags": flags,
            "description": "RAR5 with forced Quick Open (-qo+) and 5% Recovery Record (-rr5) placed after file payloads.",
            "structure": structure,
            "expected_entries": collect_expected_entries(src),
            "oracles": oracles,
        }

        # 4. valid_no_qo.rar (-qo-, -s-)
        src = new_stage("no_qo")
        write_staged_file(src, "notes.txt", make_compressible_text("no-qo", 32 * 1024))
        write_staged_file(src, "data.bin", deterministic_bytes("no-qo-bin", 48 * 1024))
        set_fixed_mtime_recursive(src)
        arc = output_dir / "valid_no_qo.rar"
        flags = ["-m3", "-s-", "-qo-"]
        run_rar_create(arc, src, flags)
        structure = summarize_rar5_structure(arc)
        if any(s["name"] == "QO" for s in structure["service_blocks"]):
            raise RuntimeError("expected no QO service block with -qo-")
        oracles = {}
        if verify:
            oracles["unrar"] = verify_with_unrar(arc, expect_ok=True)
            oracles["7z"] = verify_with_7z(arc, mode="list")
        fixtures_meta[arc.name] = {
            **file_digest_meta(arc),
            "format": "rar5",
            "category": "valid",
            "deterministic": True,
            "rar_flags": flags,
            "description": "RAR5 created with -qo- (no Quick Open service block).",
            "structure": structure,
            "expected_entries": collect_expected_entries(src),
            "oracles": oracles,
        }

        # 5. valid_blake2sp.rar (-htb, -s-)
        src = new_stage("blake2sp")
        write_staged_file(src, "blake_text.txt", make_compressible_text("blake2sp", 32 * 1024))
        write_staged_file(src, "blake_rand.bin", deterministic_bytes("blake2sp-bin", 32 * 1024))
        set_fixed_mtime_recursive(src)
        arc = output_dir / "valid_blake2sp.rar"
        flags = ["-m3", "-s-", "-htb"]
        run_rar_create(arc, src, flags)
        structure = summarize_rar5_structure(arc)
        oracles = {}
        if verify:
            oracles["unrar"] = verify_with_unrar(arc, expect_ok=True)
            oracles["7z"] = verify_with_7z(arc, mode="list")
            lta_entries = parse_entry_methods_and_sizes(inspect_unrar_lta(arc))
            if "blake2" not in lta_entries.get("blake_text.txt", {}):
                raise RuntimeError("expected BLAKE2sp hash in valid_blake2sp.rar")
        fixtures_meta[arc.name] = {
            **file_digest_meta(arc),
            "format": "rar5",
            "category": "valid",
            "deterministic": True,
            "rar_flags": flags,
            "hash_type": "blake2sp",
            "description": "RAR5 with BLAKE2sp per-file checksums (-htb).",
            "structure": structure,
            "expected_entries": collect_expected_entries(src),
            "oracles": oracles,
        }

        # 6. valid_crc32.rar (-htc, -s-)
        src = new_stage("crc32")
        write_staged_file(src, "crc_text.txt", make_compressible_text("crc32", 32 * 1024))
        write_staged_file(src, "crc_rand.bin", deterministic_bytes("crc32-bin", 32 * 1024))
        set_fixed_mtime_recursive(src)
        arc = output_dir / "valid_crc32.rar"
        flags = ["-m3", "-s-", "-htc"]
        run_rar_create(arc, src, flags)
        structure = summarize_rar5_structure(arc)
        oracles = {}
        if verify:
            oracles["unrar"] = verify_with_unrar(arc, expect_ok=True)
            oracles["7z"] = verify_with_7z(arc, mode="list")
            lta_entries = parse_entry_methods_and_sizes(inspect_unrar_lta(arc))
            if "crc32" not in lta_entries.get("crc_text.txt", {}):
                raise RuntimeError("expected CRC32 hash in valid_crc32.rar")
        fixtures_meta[arc.name] = {
            **file_digest_meta(arc),
            "format": "rar5",
            "category": "valid",
            "deterministic": True,
            "rar_flags": flags,
            "hash_type": "crc32",
            "description": "RAR5 with explicit CRC-32 per-file checksums (-htc).",
            "structure": structure,
            "expected_entries": collect_expected_entries(src),
            "oracles": oracles,
        }

        # 7. valid_solid.rar (-s, -m3, multiple similar files)
        src = new_stage("solid")
        shared_body = deterministic_bytes("solid-shared-template", 28 * 1024)
        for day in range(1, 6):
            delta = deterministic_bytes(f"solid-day-{day}", 2048)
            header = f"LOG DAY {day:02d}\n".encode("ascii")
            write_staged_file(src, f"logs/day{day:02d}.bin", header + shared_body + delta)
        set_fixed_mtime_recursive(src)
        arc = output_dir / "valid_solid.rar"
        flags = ["-m3", "-s"]
        run_rar_create(arc, src, flags)
        structure = summarize_rar5_structure(arc)
        if not structure["is_solid"]:
            raise RuntimeError("expected MHFL_SOLID flag to be set on valid_solid.rar")
        # Sanity check that solid compression genuinely reduces archive size vs non-solid.
        if arc.stat().st_size >= 60 * 1024:
            raise RuntimeError(
                f"expected solid compression of 5x30 KiB similar files < 60 KiB, got {arc.stat().st_size}"
            )
        oracles = {}
        if verify:
            oracles["unrar"] = verify_with_unrar(arc, expect_ok=True)
            oracles["7z"] = verify_with_7z(arc, mode="list")
        fixtures_meta[arc.name] = {
            **file_digest_meta(arc),
            "format": "rar5",
            "category": "valid",
            "deterministic": True,
            "rar_flags": flags,
            "description": "Solid (-s -m3) RAR5 containing 5 similar 30 KiB files sharing a 28 KiB block.",
            "structure": structure,
            "expected_entries": collect_expected_entries(src),
            "oracles": oracles,
        }

        # 8. valid_sparse.rar (-m3, -s-, 1 MiB file with large contiguous zero runs)
        src = new_stage("sparse")
        write_staged_file(src, "disk/sparse_1m.img", make_sparse_payload(1024 * 1024))
        write_staged_file(src, "README.txt", b"Sparse extraction test archive.\n")
        set_fixed_mtime_recursive(src)
        arc = output_dir / "valid_sparse.rar"
        flags = ["-m3", "-s-"]
        run_rar_create(arc, src, flags)
        structure = summarize_rar5_structure(arc)
        oracles = {}
        if verify:
            oracles["unrar"] = verify_with_unrar(arc, expect_ok=True)
            oracles["7z"] = verify_with_7z(arc, mode="list")
        fixtures_meta[arc.name] = {
            **file_digest_meta(arc),
            "format": "rar5",
            "category": "valid",
            "deterministic": True,
            "rar_flags": flags,
            "description": "Compressed (-m3) non-solid RAR5 with a 1 MiB file containing large contiguous zero runs.",
            "structure": structure,
            "expected_entries": collect_expected_entries(src),
            "oracles": oracles,
        }

        # 9. valid_symlink.rar (-ol, -s-, safe relative symlink AND escaping symlink)
        src = new_stage("symlink")
        write_staged_file(src, "target.txt", b"Safe symlink target contents.\n")
        (src / "nested").mkdir()
        os.symlink("target.txt", src / "safe_link.txt")
        os.symlink("../target.txt", src / "nested" / "up_link.txt")
        os.symlink("../../etc/passwd", src / "escape_link")
        set_fixed_mtime_recursive(src)
        arc = output_dir / "valid_symlink.rar"
        flags = ["-m0", "-s-", "-ol"]
        run_rar_create(arc, src, flags)
        structure = summarize_rar5_structure(arc)
        oracles = {}
        if verify:
            oracles["unrar"] = verify_with_unrar(arc, expect_ok=True)
            oracles["7z"] = {
                "command": None,
                "status": "skipped",
                "note": "7z 23.01 reports Data Error on RAR5 Unix symbolic link entries during 7z t",
            }
            sym_targets = parse_symlink_targets(inspect_unrar_lta(arc))
            expected_links = {
                "safe_link.txt": "target.txt",
                "nested/up_link.txt": "../target.txt",
                "escape_link": "../../etc/passwd",
            }
            for link_name, link_target in expected_links.items():
                if sym_targets.get(link_name) != link_target:
                    raise RuntimeError(
                        f"expected symlink {link_name!r} -> {link_target!r}, got {sym_targets}"
                    )
        fixtures_meta[arc.name] = {
            **file_digest_meta(arc),
            "format": "rar5",
            "category": "security",
            "deterministic": True,
            "rar_flags": flags,
            "description": "RAR5 with -ol containing safe relative symlinks and an escaping symlink (../../etc/passwd).",
            "structure": structure,
            "expected_entries": collect_expected_entries(src),
            "oracles": oracles,
        }

        # 10. encrypted_data.rar (-pTestPass123, -s-)
        src = new_stage("enc_data")
        write_staged_file(src, "secret.txt", b"Encrypted RAR5 payload contents.\n" * 64)
        write_staged_file(src, "secret.bin", deterministic_bytes("enc-data", 16 * 1024))
        set_fixed_mtime_recursive(src)
        arc = output_dir / "encrypted_data.rar"
        flags = ["-m3", "-s-", f"-p{TEST_PASSWORD}"]
        run_rar_create(arc, src, flags)
        structure = summarize_rar5_structure(arc)
        oracles = {}
        if verify:
            oracles["unrar_with_password"] = verify_with_unrar(
                arc, expect_ok=True, password=TEST_PASSWORD
            )
            oracles["unrar_without_password"] = verify_with_unrar(
                arc, expect_ok=False, password=None
            )
            oracles["7z"] = verify_with_7z(arc, mode="list")
        fixtures_meta[arc.name] = {
            **file_digest_meta(arc),
            "format": "rar5",
            "category": "encrypted",
            "deterministic": False,
            "deterministic_note": "RAR5 encryption uses a random salt per invocation.",
            "password": TEST_PASSWORD,
            "encrypted_headers": False,
            "rar_flags": ["-m3", "-s-", "-p<password>"],
            "description": "RAR5 with encrypted file data (-p) and readable headers.",
            "structure": structure,
            "expected_entries": collect_expected_entries(src),
            "oracles": oracles,
        }

        # 11. encrypted_headers.rar (-hpTestPass123, -s-)
        src = new_stage("enc_headers")
        write_staged_file(src, "hidden.txt", b"Encrypted headers and payload contents.\n" * 64)
        write_staged_file(src, "hidden.bin", deterministic_bytes("enc-hdr", 16 * 1024))
        set_fixed_mtime_recursive(src)
        arc = output_dir / "encrypted_headers.rar"
        flags = ["-m3", "-s-", f"-hp{TEST_PASSWORD}"]
        run_rar_create(arc, src, flags)
        structure = summarize_rar5_structure(arc)
        if not structure["has_encrypted_headers"]:
            raise RuntimeError("expected encryption header (type 4) in encrypted_headers.rar")
        oracles = {}
        if verify:
            oracles["unrar_with_password"] = verify_with_unrar(
                arc, expect_ok=True, password=TEST_PASSWORD
            )
            oracles["unrar_without_password"] = verify_with_unrar(
                arc, expect_ok=False, password=None
            )
            oracles["7z"] = verify_with_7z(arc, mode="list", password=TEST_PASSWORD)
        fixtures_meta[arc.name] = {
            **file_digest_meta(arc),
            "format": "rar5",
            "category": "encrypted",
            "deterministic": False,
            "deterministic_note": "RAR5 header encryption uses a random salt per invocation.",
            "password": TEST_PASSWORD,
            "encrypted_headers": True,
            "rar_flags": ["-m3", "-s-", "-hp<password>"],
            "description": "RAR5 with encrypted file data and headers (-hp).",
            "structure": structure,
            "expected_entries": collect_expected_entries(src),
            "oracles": oracles,
        }

        # 12. multivol.part1.rar (+ .part2.rar, ... via -v64k on ~200 KiB incompressible data)
        src = new_stage("multivol")
        write_staged_file(src, "big_random.bin", deterministic_bytes("multivol-200k", 200 * 1024))
        set_fixed_mtime_recursive(src)
        arc_base = output_dir / "multivol.rar"
        flags = ["-m3", "-s-", "-v64k"]
        run_rar_create(arc_base, src, flags)
        volumes = sorted(output_dir.glob("multivol.part*.rar"))
        if len(volumes) < 3:
            raise RuntimeError(f"expected >=3 multi-volume parts with -v64k, got {[v.name for v in volumes]}")
        first_vol = volumes[0]
        structure = summarize_rar5_structure(first_vol)
        if not structure["is_volume"]:
            raise RuntimeError("expected MHFL_VOLUME flag on multivol.part1.rar")
        oracles = {}
        if verify:
            oracles["unrar"] = verify_with_unrar(first_vol, expect_ok=True)
            oracles["7z"] = verify_with_7z(first_vol, mode="list")
        fixtures_meta[first_vol.name] = {
            **file_digest_meta(first_vol),
            "format": "rar5",
            "category": "multivolume",
            "deterministic": True,
            "rar_flags": flags,
            "volumes": [file_digest_meta(v) for v in volumes],
            "description": "Multi-volume RAR5 (-v64k, -s-) split across >=3 volumes on 200 KiB incompressible data.",
            "structure": structure,
            "expected_entries": collect_expected_entries(src),
            "oracles": oracles,
        }

    # Derived negative & sniffing fixtures based on valid_compressed.rar.
    base_path = output_dir / "valid_compressed.rar"
    base_bytes = base_path.read_bytes()
    base_blocks = scan_rar5_blocks(base_bytes)
    file_blocks = [b for b in base_blocks if b.header_type == RAR5_HDR_FILE and b.data_size >= 1024]
    if not file_blocks:
        raise RuntimeError("expected at least one file block >= 1024 bytes in valid_compressed.rar")
    largest_block = max(file_blocks, key=lambda b: b.data_size)

    # 13. corrupted_payload.rar (flip bytes strictly inside payload, headers stay valid)
    corrupt_payload = bytearray(base_bytes)
    flip_start = largest_block.data_offset + largest_block.data_size // 2
    for i in range(4):
        corrupt_payload[flip_start + i] ^= 0xFF
    arc = output_dir / "corrupted_payload.rar"
    arc.write_bytes(bytes(corrupt_payload))
    structure = summarize_rar5_structure(arc)
    if not structure["all_header_crcs_valid"]:
        raise RuntimeError("corrupted_payload.rar unexpectedly broke header CRCs")
    oracles = {}
    if verify:
        oracles["unrar"] = verify_with_unrar(arc, expect_ok=False)
    fixtures_meta[arc.name] = {
        **file_digest_meta(arc),
        "format": "rar5",
        "category": "corrupted",
        "deterministic": True,
        "derived_from": base_path.name,
        "mutation": {
            "kind": "flip_payload_bytes",
            "entry_name": largest_block.entry_name,
            "offset": flip_start,
            "length": 4,
        },
        "description": "Copy of valid_compressed.rar with 4 flipped bytes strictly inside a file payload (headers valid).",
        "structure": structure,
        "oracles": oracles,
    }

    # 14. corrupted_header.rar (derived from valid_no_qo.rar so no QO cache masks the bad header CRC)
    no_qo_path = output_dir / "valid_no_qo.rar"
    no_qo_bytes = no_qo_path.read_bytes()
    no_qo_blocks = scan_rar5_blocks(no_qo_bytes)
    first_file_block = next(b for b in no_qo_blocks if b.header_type == RAR5_HDR_FILE)
    corrupt_header = bytearray(no_qo_bytes)
    corrupt_header[first_file_block.header_crc_offset] ^= 0xFF
    arc = output_dir / "corrupted_header.rar"
    arc.write_bytes(bytes(corrupt_header))
    structure = summarize_rar5_structure(arc)
    if structure["all_header_crcs_valid"]:
        raise RuntimeError("corrupted_header.rar unexpectedly retained valid header CRCs")
    oracles = {}
    if verify:
        oracles["unrar"] = verify_with_unrar(arc, expect_ok=False)
    fixtures_meta[arc.name] = {
        **file_digest_meta(arc),
        "format": "rar5",
        "category": "corrupted",
        "deterministic": True,
        "derived_from": no_qo_path.name,
        "mutation": {
            "kind": "flip_header_crc",
            "entry_name": first_file_block.entry_name,
            "offset": first_file_block.header_crc_offset,
            "length": 1,
        },
        "description": (
            "Copy of valid_no_qo.rar with corrupted file-header CRC-32 byte "
            "(derived from valid_no_qo.rar so a QO cached header cannot mask the corruption)."
        ),
        "structure": structure,
        "oracles": oracles,
    }

    # 15. truncated.rar (truncated strictly mid-payload)
    trunc_at = largest_block.data_offset + largest_block.data_size // 2
    arc = output_dir / "truncated.rar"
    arc.write_bytes(base_bytes[:trunc_at])
    oracles = {}
    if verify:
        oracles["unrar"] = verify_with_unrar(arc, expect_ok=False)
    fixtures_meta[arc.name] = {
        **file_digest_meta(arc),
        "format": "rar5",
        "category": "corrupted",
        "deterministic": True,
        "derived_from": base_path.name,
        "mutation": {
            "kind": "truncate_mid_payload",
            "entry_name": largest_block.entry_name,
            "truncated_size": trunc_at,
            "original_size": len(base_bytes),
        },
        "description": "Copy of valid_compressed.rar truncated mid-payload.",
        "oracles": oracles,
    }

    # 16. misnamed_rar.zip (valid RAR5 file named .zip for magic-byte sniffing)
    arc = output_dir / "misnamed_rar.zip"
    arc.write_bytes(base_bytes)
    oracles = {}
    if verify:
        oracles["unrar"] = verify_with_unrar(arc, expect_ok=True)
        oracles["7z"] = verify_with_7z(arc, mode="list")
    fixtures_meta[arc.name] = {
        **file_digest_meta(arc),
        "format": "rar5",
        "category": "valid",
        "deterministic": True,
        "derived_from": base_path.name,
        "description": "Exact copy of valid_compressed.rar named .zip to test magic-byte sniffing.",
        "expected_entries": fixtures_meta[base_path.name]["expected_entries"],
        "oracles": oracles,
    }

    # 17. synthetic_path_traversal_rar5.rar (stored RAR5 header framing only)
    traversal_entries = [
        ("../../etc/passwd", b"root:x:0:0:root:/root:/bin/bash\n"),
        ("safe.txt", b"safe stored entry\n"),
    ]
    arc = output_dir / "synthetic_path_traversal_rar5.rar"
    arc.write_bytes(build_synthetic_rar5_stored_archive(traversal_entries))
    structure = summarize_rar5_structure(arc)
    if not structure["all_header_crcs_valid"]:
        raise RuntimeError("synthetic_path_traversal_rar5.rar produced invalid header CRCs")
    oracles = {}
    if verify:
        # Listing must succeed; `unrar t` verifies CRCs without writing to disk.
        oracles["unrar_list"] = {
            "command": "unrar lta",
            "returncode": run_cmd(["unrar", "lta", str(arc)], check=True).returncode,
            "ok": True,
        }
        oracles["unrar"] = verify_with_unrar(arc, expect_ok=True)
        oracles["7z"] = verify_with_7z(arc, mode="list")
    fixtures_meta[arc.name] = {
        **file_digest_meta(arc),
        "format": "rar5",
        "category": "security",
        "synthetic": True,
        "deterministic": True,
        "description": (
            "Synthesized stored RAR5 (public header framing only) with a '../../etc/passwd' "
            "path-traversal entry for RAR Slip rejection testing."
        ),
        "structure": structure,
        "expected_entries": [
            {
                "path": name,
                "type": "file",
                "size": len(data),
                "crc32": f"{zlib.crc32(data) & 0xFFFFFFFF:08x}",
                "sha256": hashlib.sha256(data).hexdigest(),
            }
            for name, data in traversal_entries
        ],
        "oracles": oracles,
    }

    # 18. synthetic_rar4_stored.rar (stored RAR4 header framing only; rar 7.00 dropped -ma4)
    rar4_entries = [
        ("hello_rar4.txt", b"Hello from a minimal stored RAR4 fixture!\n"),
        ("nested/data.bin", deterministic_bytes("rar4-stored", 4096)),
    ]
    arc = output_dir / "synthetic_rar4_stored.rar"
    arc.write_bytes(build_synthetic_rar4_stored_archive(rar4_entries))
    oracles = {}
    if verify:
        oracles["unrar"] = verify_with_unrar(arc, expect_ok=True)
        oracles["7z"] = verify_with_7z(arc, mode="test")
    fixtures_meta[arc.name] = {
        **file_digest_meta(arc),
        "format": "rar4",
        "category": "valid",
        "synthetic": True,
        "deterministic": True,
        "description": (
            "Synthesized stored RAR4 (public header framing only) because local rar 7.00 "
            "removed -ma4; exercises RAR4 magic detection and stored extraction."
        ),
        "expected_entries": [
            {
                "path": name,
                "type": "file",
                "size": len(data),
                "crc32": f"{zlib.crc32(data) & 0xFFFFFFFF:08x}",
                "sha256": hashlib.sha256(data).hexdigest(),
            }
            for name, data in rar4_entries
        ],
        "oracles": oracles,
    }

    manifest = {
        "schema_version": 1,
        "generator": "tests/generate_test_rar_archives.py",
        "fixed_mtime": FIXED_MTIME,
        "tools": tools,
        "verified": verify,
        "notes": [
            "Do not commit generated binary RAR fixtures to git.",
            "rar 7.00 removed -ma4; synthetic_rar4_stored.rar covers stored RAR4 via public header framing.",
            "synthetic_path_traversal_rar5.rar covers RAR Slip via public stored RAR5 header framing.",
            "encrypted_data.rar, encrypted_headers.rar, and valid_with_qo_and_rr.rar vary across runs (random salt / RR metadata).",
        ],
        "fixtures": fixtures_meta,
    }
    manifest_path = output_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    return manifest


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    default_dir = Path(__file__).resolve().parent / "test_data" / "rar"
    parser = argparse.ArgumentParser(
        description="Generate deterministic RAR test fixtures and manifest.json for Unpackr."
    )
    parser.add_argument(
        "output_dir",
        nargs="?",
        type=Path,
        default=default_dir,
        help=f"Output directory for generated fixtures (default: {default_dir})",
    )
    parser.add_argument(
        "--skip-verify",
        action="store_true",
        help="Skip unrar/7z oracle verification checks.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    manifest = generate_fixtures(args.output_dir, verify=not args.skip_verify)
    print(
        f"Generated {len(manifest['fixtures'])} RAR fixtures + manifest.json in {args.output_dir.resolve()}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
