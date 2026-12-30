//! Section 4 Stress Suite: Adversarial Fuzz/Mutation Barrage & Repeated SIGKILL Crash-Recovery.
//!
//! 1. Deterministic seeded PRNG mutation/truncation/bit-flip barrages (no panics, no hangs):
//!    - RAR4 & RAR5 header scanners (`RarInspector::inspect` / `ArchiveInspector::inspect`)
//!    - ZIP / Zip64 / WinZip AES `0x9901` (`ZipInspector::inspect` / `inspect_entry_encryption`)
//!    - TAR* & 7-Zip (`TarInspector::inspect*` / `SevenZInspector::inspect*`)
//!    - `sanitize_entry_path`, `resolve_safe_dest`, `SelectionMatcher::compile` / `matches`
//! 2. Repeated `SIGKILL` crash-recovery cycles (`#[cfg(unix)]`):
//!    - Non-solid RAR5 with `--reclaim-archive --yes` (3 fresh runs, varied kill points)
//!    - Solid RAR5 (2 fresh runs, varied kill points, verifies LZ window intact)
//!    - ZIP `TailTruncate` killed strictly after `tail_truncated_offset != null` (2 cycles)

use std::fs::{self, File};
#[cfg(unix)]
use std::io::Write;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Component;
#[cfg(unix)]
use std::path::Path;
use std::time::{Duration, Instant};

use crc32fast::Hasher as Crc32Hasher;
use tempfile::{tempdir, NamedTempFile};
use unpackr::archive::{
    detect_archive_format_from_bytes, ArchiveEntryMetadata, ArchiveFormat, ArchiveInspector,
    CompressionMethod, EntryState, ZipInspector, RAR4_SIGNATURE, RAR5_SIGNATURE, SEVENZ_SIGNATURE,
    WINZIP_AES_EXTRA_TAG, WINZIP_AES_METHOD,
};
use unpackr::extraction::SelectionMatcher;
use unpackr::security::{resolve_safe_dest, sanitize_entry_path};

// ---------------------------------------------------------------------------
// Deterministic xorshift64 PRNG
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        })
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn usize_range(&mut self, upper_exclusive: usize) -> usize {
        if upper_exclusive == 0 {
            return 0;
        }
        (self.next_u64() as usize) % upper_exclusive
    }

    fn next_u8(&mut self) -> u8 {
        self.next_u64() as u8
    }

    fn fill_bytes(&mut self, out: &mut [u8]) {
        for b in out.iter_mut() {
            *b = self.next_u8();
        }
    }

    fn gen_vec(&mut self, max_len: usize) -> Vec<u8> {
        let len = self.usize_range(max_len + 1);
        let mut v = vec![0u8; len];
        self.fill_bytes(&mut v);
        v
    }

    fn flip_bits(&mut self, data: &mut [u8], flips: usize) {
        if data.is_empty() {
            return;
        }
        for _ in 0..flips {
            let idx = self.usize_range(data.len());
            let bit = 1u8 << (self.usize_range(8) as u8);
            data[idx] ^= bit;
        }
    }

    fn mutate_buffer(&mut self, seed_buf: &[u8]) -> Vec<u8> {
        let mut out = seed_buf.to_vec();
        match self.usize_range(6) {
            0 => {
                // Random bit flips
                let flips = 1 + self.usize_range(8);
                self.flip_bits(&mut out, flips);
            }
            1 => {
                // Truncate to random length
                let new_len = self.usize_range(out.len().saturating_add(1));
                out.truncate(new_len);
            }
            2 => {
                // Overwrite small slice with extreme byte values
                if !out.is_empty() {
                    let start = self.usize_range(out.len());
                    let count = (1 + self.usize_range(8)).min(out.len() - start);
                    let extreme = match self.usize_range(4) {
                        0 => 0x00,
                        1 => 0xFF,
                        2 => 0x80,
                        _ => 0x7F,
                    };
                    for b in &mut out[start..start + count] {
                        *b = extreme;
                    }
                }
            }
            3 => {
                // Append random garbage
                let tail = self.gen_vec(64);
                out.extend_from_slice(&tail);
            }
            4 => {
                // Insert bytes at random position
                let pos = if out.is_empty() {
                    0
                } else {
                    self.usize_range(out.len())
                };
                let ins = self.gen_vec(16);
                out.splice(pos..pos, ins);
            }
            _ => {
                // Delete a slice
                if out.len() > 2 {
                    let start = self.usize_range(out.len() - 1);
                    let end = (start + 1 + self.usize_range(16)).min(out.len());
                    out.drain(start..end);
                }
            }
        }
        out
    }
}

// ---------------------------------------------------------------------------
// Synthetic seed builders
// ---------------------------------------------------------------------------

fn encode_rar5_vint(mut val: u64, out: &mut Vec<u8>) {
    loop {
        let mut b = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            b |= 0x80;
        }
        out.push(b);
        if val == 0 {
            break;
        }
    }
}

fn push_rar5_block(
    out: &mut Vec<u8>,
    header_type: u64,
    header_flags: u64,
    body: &[u8],
    data: &[u8],
) {
    let mut header_content = Vec::new();
    encode_rar5_vint(header_type, &mut header_content);
    encode_rar5_vint(header_flags, &mut header_content);
    if (header_flags & 0x0002) != 0 {
        encode_rar5_vint(data.len() as u64, &mut header_content);
    }
    header_content.extend_from_slice(body);

    let mut size_vint = Vec::new();
    encode_rar5_vint(header_content.len() as u64, &mut size_vint);

    let mut hasher = Crc32Hasher::new();
    hasher.update(&size_vint);
    hasher.update(&header_content);
    let crc = hasher.finalize();

    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&size_vint);
    out.extend_from_slice(&header_content);
    out.extend_from_slice(data);
}

fn build_rar5_seed(with_extra: bool, with_end: bool) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(RAR5_SIGNATURE);
    // Main header (type=1, flags=0, arch_flags=0)
    push_rar5_block(&mut out, 1, 0, &[0x00], &[]);
    // File header (type=2, flags=DATA | optional EXTRA)
    let mut body = Vec::new();
    let mut flags = 0x0002u64;
    if with_extra {
        flags |= 0x0001;
        // extra area size = 1, zero-size / minimal record
        body.push(0x01);
        body.push(0x00);
    }
    // file flags = 0, unpacked_size = 5, attrs = 0, compression = 0 (store), host_os = 0, name_len = 5
    body.extend_from_slice(&[0x00, 0x05, 0x00, 0x00, 0x00, 0x05]);
    body.extend_from_slice(b"a.txt");
    push_rar5_block(&mut out, 2, flags, &body, b"hello");
    if with_end {
        push_rar5_block(&mut out, 5, 0, &[0x00], &[]);
    }
    out
}

fn rar4_crc16(header_after_crc: &[u8]) -> u16 {
    let mut hasher = Crc32Hasher::new();
    hasher.update(header_after_crc);
    (hasher.finalize() & 0xFFFF) as u16
}

fn push_rar4_block(out: &mut Vec<u8>, head_type: u8, head_flags: u16, rest: &[u8], data: &[u8]) {
    let head_size = (7 + rest.len()) as u16;
    let mut body = Vec::with_capacity(5 + rest.len());
    body.push(head_type);
    body.extend_from_slice(&head_flags.to_le_bytes());
    body.extend_from_slice(&head_size.to_le_bytes());
    body.extend_from_slice(rest);
    let crc = rar4_crc16(&body);
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&body);
    out.extend_from_slice(data);
}

fn build_rar4_seed(with_end: bool, large_sizes: bool) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(RAR4_SIGNATURE);
    // MAIN header (0x73), 6 reserved bytes
    push_rar4_block(&mut out, 0x73, 0x0000, &[0u8; 6], &[]);
    // FILE header (0x74)
    let data = b"hello";
    let mut flags = 0x8000u16; // LONG_BLOCK
    if large_sizes {
        flags |= 0x0100; // LHD_LARGE
    }
    let name = b"a.txt";
    let mut rest = Vec::new();
    rest.extend_from_slice(&(data.len() as u32).to_le_bytes()); // pack_size
    rest.extend_from_slice(&(data.len() as u32).to_le_bytes()); // unp_size
    rest.push(2); // host_os = Unix
    rest.extend_from_slice(&0x3610_A686u32.to_le_bytes()); // crc
    rest.extend_from_slice(&0u32.to_le_bytes()); // ftime
    rest.push(29); // unp_ver
    rest.push(0x30); // method store
    rest.extend_from_slice(&(name.len() as u16).to_le_bytes()); // name_size
    rest.extend_from_slice(&0u32.to_le_bytes()); // attr
    if large_sizes {
        rest.extend_from_slice(&u32::MAX.to_le_bytes()); // high_pack_size
        rest.extend_from_slice(&u32::MAX.to_le_bytes()); // high_unp_size
    }
    rest.extend_from_slice(name);
    push_rar4_block(&mut out, 0x74, flags, &rest, data);
    if with_end {
        push_rar4_block(&mut out, 0x7B, 0x4000, &[], &[]);
    }
    out
}

fn build_stored_zip_seed(winzip_aes: bool) -> Vec<u8> {
    let mut out = Vec::new();
    let name = b"file.bin";
    let payload = b"payload_data_12345";
    let extra: Vec<u8> = if winzip_aes {
        // 0x9901 extra field: tag(2) + size(2=7) + version(2=2) + vendor(2="AE") + strength(1=3) + method(2=0)
        vec![
            0x01, 0x99, 0x07, 0x00, 0x02, 0x00, b'A', b'E', 0x03, 0x00, 0x00,
        ]
    } else {
        Vec::new()
    };
    let flags: u16 = if winzip_aes { 0x0001 } else { 0x0000 };
    let method: u16 = if winzip_aes { WINZIP_AES_METHOD } else { 0 };
    let lfh_offset = out.len() as u32;

    // Local File Header
    out.extend_from_slice(&[0x50, 0x4b, 0x03, 0x04]);
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&method.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // mod time
    out.extend_from_slice(&0u16.to_le_bytes()); // mod date
    out.extend_from_slice(&0u32.to_le_bytes()); // crc
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&(extra.len() as u16).to_le_bytes());
    out.extend_from_slice(name);
    out.extend_from_slice(&extra);
    out.extend_from_slice(payload);

    // Central Directory Header
    let cd_offset = out.len() as u32;
    out.extend_from_slice(&[0x50, 0x4b, 0x01, 0x02]);
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&method.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&(extra.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len
    out.extend_from_slice(&0u16.to_le_bytes()); // disk start
    out.extend_from_slice(&0u16.to_le_bytes()); // internal attr
    out.extend_from_slice(&0u32.to_le_bytes()); // external attr
    out.extend_from_slice(&lfh_offset.to_le_bytes());
    out.extend_from_slice(name);
    out.extend_from_slice(&extra);
    let cd_size = (out.len() as u32) - cd_offset;

    // EOCD
    out.extend_from_slice(&[0x50, 0x4b, 0x05, 0x06]);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn build_tar_ustar_seed(name: &str, payload: &[u8], typeflag: u8) -> Vec<u8> {
    let mut header = [0u8; 512];
    let name_bytes = name.as_bytes();
    let take = name_bytes.len().min(100);
    header[..take].copy_from_slice(&name_bytes[..take]);
    // mode
    header[100..108].copy_from_slice(b"0000644\0");
    // uid/gid
    header[108..116].copy_from_slice(b"0000000\0");
    header[116..124].copy_from_slice(b"0000000\0");
    // size in octal
    let size_str = format!("{:011o}\0", payload.len());
    header[124..136].copy_from_slice(size_str.as_bytes());
    // mtime
    header[136..148].copy_from_slice(b"00000000000\0");
    // chksum spaces
    header[148..156].copy_from_slice(b"        ");
    header[156] = typeflag;
    // ustar magic + version
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    // compute checksum
    let sum: u32 = header.iter().map(|&b| b as u32).sum();
    let chksum_str = format!("{:06o}\0 ", sum);
    header[148..156].copy_from_slice(chksum_str.as_bytes());

    let mut out = Vec::with_capacity(512 + payload.len() + 1024);
    out.extend_from_slice(&header);
    out.extend_from_slice(payload);
    let rem = payload.len() % 512;
    if rem != 0 {
        out.resize(out.len() + (512 - rem), 0);
    }
    out.resize(out.len() + 1024, 0);
    out
}

fn build_sevenz_seed() -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(SEVENZ_SIGNATURE); // 6 bytes
    out.extend_from_slice(&[0x00, 0x04]); // major=0, minor=4
    out.extend_from_slice(&0u32.to_le_bytes()); // start header CRC placeholder
    out.extend_from_slice(&0u64.to_le_bytes()); // next header offset
    out.extend_from_slice(&0u64.to_le_bytes()); // next header size
    out.extend_from_slice(&0u32.to_le_bytes()); // next header CRC
                                                // compute start header CRC over bytes 12..32
    let mut hasher = Crc32Hasher::new();
    hasher.update(&out[12..32]);
    let crc = hasher.finalize();
    out[8..12].copy_from_slice(&crc.to_le_bytes());
    out
}

// ---------------------------------------------------------------------------
// 1. Adversarial parser/scanner mutation barrage
// ---------------------------------------------------------------------------

#[test]
fn fuzz_rar4_and_rar5_scan_mutation_barrage() {
    let start = Instant::now();
    let mut rng = Rng::new(0x5241_5234_5241_5235);
    let tmp = NamedTempFile::new().unwrap();
    let path = tmp.path();

    let rar4_seed_ok = build_rar4_seed(true, false);
    let rar4_seed_no_end = build_rar4_seed(false, false);
    let rar4_seed_huge = build_rar4_seed(true, true);

    let rar5_seed_ok = build_rar5_seed(false, true);
    let rar5_seed_extra = build_rar5_seed(true, true);
    let rar5_seed_no_end = build_rar5_seed(true, false);

    // Crafted adversarial RAR4/RAR5 corpora
    let mut crafted_rar4: Vec<Vec<u8>> = vec![
        rar4_seed_ok.clone(),
        rar4_seed_no_end.clone(),
        rar4_seed_huge.clone(),
        // Zero head_size loop trap check
        {
            let mut v = RAR4_SIGNATURE.to_vec();
            v.extend_from_slice(&[0u8; 16]);
            v
        },
        // Overlapping/huge pack_size
        {
            let mut v = rar4_seed_ok.clone();
            if v.len() > 35 {
                v[27..31].copy_from_slice(&u32::MAX.to_le_bytes());
            }
            v
        },
    ];
    for len in 0..rar4_seed_ok.len() {
        crafted_rar4.push(rar4_seed_ok[..len].to_vec());
    }

    let mut crafted_rar5: Vec<Vec<u8>> = vec![
        rar5_seed_ok.clone(),
        rar5_seed_extra.clone(),
        rar5_seed_no_end.clone(),
        // Absurd vints: 11 continuation bytes
        {
            let mut v = RAR5_SIGNATURE.to_vec();
            v.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
            v.extend_from_slice(&[0x80; 11]);
            v.push(0x01);
            v
        },
        // u64 overflow vint
        {
            let mut v = RAR5_SIGNATURE.to_vec();
            v.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
            v.extend_from_slice(&[0xFF; 9]);
            v.push(0x02);
            v
        },
        // Huge header size (> 16 MiB)
        {
            let mut v = RAR5_SIGNATURE.to_vec();
            v.extend_from_slice(&[0x00; 4]);
            encode_rar5_vint(32 * 1024 * 1024, &mut v);
            v.extend_from_slice(&[0x01, 0x00, 0x00]);
            v
        },
        // Zero-size extra record loop trap
        {
            let mut v = RAR5_SIGNATURE.to_vec();
            let mut body = vec![0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01]; // extra_size = 2
            body.extend_from_slice(&[0x00, 0x00]); // zero record size
            push_rar5_block(&mut v, 2, 0x0001, &body, &[]);
            v
        },
        // Huge data size
        {
            let mut v = RAR5_SIGNATURE.to_vec();
            let mut hdr = Vec::new();
            encode_rar5_vint(2, &mut hdr);
            encode_rar5_vint(0x0002, &mut hdr);
            encode_rar5_vint(u64::MAX / 2, &mut hdr);
            hdr.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x01, b'x']);
            let mut sz = Vec::new();
            encode_rar5_vint(hdr.len() as u64, &mut sz);
            let mut h = Crc32Hasher::new();
            h.update(&sz);
            h.update(&hdr);
            v.extend_from_slice(&h.finalize().to_le_bytes());
            v.extend_from_slice(&sz);
            v.extend_from_slice(&hdr);
            v
        },
    ];
    for len in 0..rar5_seed_extra.len() {
        crafted_rar5.push(rar5_seed_extra[..len].to_vec());
    }

    let mut total_rar4 = 0usize;
    let mut total_rar5 = 0usize;

    for (i, buf) in crafted_rar4.iter().enumerate() {
        fs::write(path, buf).unwrap();
        let res = catch_unwind(AssertUnwindSafe(|| {
            let _ = detect_archive_format_from_bytes(buf);
            #[cfg(feature = "rar")]
            let _ = unpackr::archive::RarInspector::inspect(path);
            let _ = ArchiveInspector::inspect(path);
        }));
        assert!(
            res.is_ok(),
            "PANIC on crafted RAR4 case #{i} (len={})",
            buf.len()
        );
        total_rar4 += 1;
    }

    for (i, buf) in crafted_rar5.iter().enumerate() {
        fs::write(path, buf).unwrap();
        let res = catch_unwind(AssertUnwindSafe(|| {
            let _ = detect_archive_format_from_bytes(buf);
            #[cfg(feature = "rar")]
            let _ = unpackr::archive::RarInspector::inspect(path);
            let _ = ArchiveInspector::inspect(path);
        }));
        assert!(
            res.is_ok(),
            "PANIC on crafted RAR5 case #{i} (len={})",
            buf.len()
        );
        total_rar5 += 1;
    }

    let mutations_per_family = 2500usize;
    for i in 0..mutations_per_family {
        let buf = match i % 4 {
            0 => rng.mutate_buffer(&rar4_seed_ok),
            1 => rng.mutate_buffer(&rar4_seed_no_end),
            2 => rng.mutate_buffer(&rar4_seed_huge),
            _ => {
                let mut v = RAR4_SIGNATURE.to_vec();
                v.extend_from_slice(&rng.gen_vec(256));
                v
            }
        };
        fs::write(path, &buf).unwrap();
        let res = catch_unwind(AssertUnwindSafe(|| {
            #[cfg(feature = "rar")]
            let _ = unpackr::archive::RarInspector::inspect(path);
            let _ = ArchiveInspector::inspect(path);
        }));
        assert!(
            res.is_ok(),
            "PANIC on mutated RAR4 iter={i} len={} bytes={:02x?}",
            buf.len(),
            &buf[..buf.len().min(32)]
        );
        total_rar4 += 1;
    }

    for i in 0..mutations_per_family {
        let buf = match i % 4 {
            0 => rng.mutate_buffer(&rar5_seed_ok),
            1 => rng.mutate_buffer(&rar5_seed_extra),
            2 => rng.mutate_buffer(&rar5_seed_no_end),
            _ => {
                let mut v = RAR5_SIGNATURE.to_vec();
                v.extend_from_slice(&rng.gen_vec(256));
                v
            }
        };
        fs::write(path, &buf).unwrap();
        let res = catch_unwind(AssertUnwindSafe(|| {
            #[cfg(feature = "rar")]
            let _ = unpackr::archive::RarInspector::inspect(path);
            let _ = ArchiveInspector::inspect(path);
        }));
        assert!(
            res.is_ok(),
            "PANIC on mutated RAR5 iter={i} len={} bytes={:02x?}",
            buf.len(),
            &buf[..buf.len().min(32)]
        );
        total_rar5 += 1;
    }

    let elapsed = start.elapsed();
    eprintln!(
        "[fuzz_rar4_and_rar5] rar4={} rar5={} elapsed={:.2}s",
        total_rar4,
        total_rar5,
        elapsed.as_secs_f64()
    );
    assert!(
        elapsed < Duration::from_secs(60),
        "RAR mutation barrage took too long: {:?}",
        elapsed
    );
}

#[test]
fn fuzz_zip_zip64_and_aes_mutation_barrage() {
    let start = Instant::now();
    let mut rng = Rng::new(0x5A49_5036_3441_4553);
    let tmp = NamedTempFile::new().unwrap();
    let path = tmp.path();

    let zip_seed = build_stored_zip_seed(false);
    let aes_seed = build_stored_zip_seed(true);

    // Crafted bogus 0x9901 WinZip AES extra fields
    let mut cases: Vec<Vec<u8>> = vec![zip_seed.clone(), aes_seed.clone()];
    for extra_len in 0u16..=8 {
        let mut extra = Vec::new();
        extra.extend_from_slice(&WINZIP_AES_EXTRA_TAG.to_le_bytes());
        extra.extend_from_slice(&extra_len.to_le_bytes());
        extra.extend(std::iter::repeat_n(0x41u8, extra_len as usize));
        cases.push(make_custom_lfh_zip(&extra, true));
    }
    for version in [0u16, 1, 2, 3, u16::MAX] {
        for strength in [0u8, 1, 2, 3, 4, 255] {
            let mut extra = Vec::new();
            extra.extend_from_slice(&WINZIP_AES_EXTRA_TAG.to_le_bytes());
            extra.extend_from_slice(&7u16.to_le_bytes());
            extra.extend_from_slice(&version.to_le_bytes());
            extra.extend_from_slice(b"AE");
            extra.push(strength);
            extra.extend_from_slice(&0u16.to_le_bytes());
            cases.push(make_custom_lfh_zip(&extra, true));
        }
    }
    // Truncated prefixes of both seeds
    for len in 0..zip_seed.len() {
        cases.push(zip_seed[..len].to_vec());
    }
    for len in 0..aes_seed.len() {
        cases.push(aes_seed[..len].to_vec());
    }
    // Huge name/extra lengths in LFH
    {
        let mut bad = zip_seed.clone();
        bad[26..28].copy_from_slice(&u16::MAX.to_le_bytes());
        bad[28..30].copy_from_slice(&u16::MAX.to_le_bytes());
        cases.push(bad);
    }

    let synthetic_aes_entry = ArchiveEntryMetadata {
        index: 0,
        name: "file.bin".to_string(),
        compressed_size: 16,
        uncompressed_size: 16,
        compression_method: CompressionMethod::Unsupported(WINZIP_AES_METHOD),
        crc32: 0,
        local_header_offset: 0,
        data_offset: 0,
        is_dir: false,
        is_symlink: false,
        external_attributes: 0,
        general_purpose_flags: 0x0001,
        state: EntryState::Pending,
        is_encrypted: true,
        has_crc32: false,
        is_solid_continuation: false,
        is_split: false,
        unix_mode: None,
        reclaimable: false,
        symlink_target: None,
        blake2sp: None,
        header_end_offset: None,
        reclaim_ceiling_offset: None,
    };

    let mut total = 0usize;
    for i in 0..(cases.len() + 3000) {
        let buf = if i < cases.len() {
            cases[i].clone()
        } else {
            match i % 5 {
                0 => rng.mutate_buffer(&zip_seed),
                1 => rng.mutate_buffer(&aes_seed),
                2 => {
                    // Malformed Zip64 locator + EOCD
                    let mut v = rng.gen_vec(64);
                    v.extend_from_slice(&[0x50, 0x4b, 0x06, 0x07]);
                    v.extend_from_slice(&rng.gen_vec(16));
                    v.extend_from_slice(&[0x50, 0x4b, 0x05, 0x06]);
                    v.extend_from_slice(&rng.gen_vec(22));
                    v
                }
                3 => {
                    // Pure random bytes with LFH magic
                    let mut v = vec![0x50, 0x4b, 0x03, 0x04];
                    v.extend_from_slice(&rng.gen_vec(256));
                    v
                }
                _ => rng.gen_vec(384),
            }
        };
        let file_size = buf.len() as u64;
        fs::write(path, &buf).unwrap();

        let res = catch_unwind(AssertUnwindSafe(|| {
            if let Ok(insp) = ZipInspector::inspect(path) {
                assert!(insp.central_directory_offset <= file_size);
                for entry in &insp.entries {
                    assert!(entry.local_header_offset <= file_size);
                    assert!(entry.data_offset <= file_size);
                    assert!(entry.data_offset.saturating_add(entry.compressed_size) <= file_size);
                    if entry.is_encrypted() {
                        if let Ok(mut f) = File::open(path) {
                            let _ = ZipInspector::inspect_entry_encryption(&mut f, entry);
                        }
                    }
                }
            }
            if let Ok(mut f) = File::open(path) {
                let _ = ZipInspector::inspect_entry_encryption(&mut f, &synthetic_aes_entry);
            }
        }));
        assert!(
            res.is_ok(),
            "PANIC on ZIP/AES iter={i} len={} bytes={:02x?}",
            buf.len(),
            &buf[..buf.len().min(32)]
        );
        total += 1;
    }

    let elapsed = start.elapsed();
    eprintln!(
        "[fuzz_zip_zip64_aes] total={} elapsed={:.2}s",
        total,
        elapsed.as_secs_f64()
    );
    assert!(
        elapsed < Duration::from_secs(60),
        "ZIP mutation barrage took too long: {:?}",
        elapsed
    );
}

fn make_custom_lfh_zip(extra: &[u8], winzip_aes: bool) -> Vec<u8> {
    let mut out = Vec::new();
    let name = b"f";
    let flags: u16 = if winzip_aes { 0x0001 } else { 0 };
    let method: u16 = if winzip_aes { WINZIP_AES_METHOD } else { 0 };
    out.extend_from_slice(&[0x50, 0x4b, 0x03, 0x04]);
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&method.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&(extra.len() as u16).to_le_bytes());
    out.extend_from_slice(name);
    out.extend_from_slice(extra);
    out
}

#[test]
fn fuzz_tar_and_sevenz_mutation_barrage() {
    let start = Instant::now();
    let mut rng = Rng::new(0x5441_5237_5A42_4F4D);
    let tmp = NamedTempFile::new().unwrap();
    let path = tmp.path();

    let tar_ok = build_tar_ustar_seed("dir/hello.txt", b"world", b'0');
    let tar_trav = build_tar_ustar_seed("../../etc/passwd", b"x", b'0');
    let tar_bomb = {
        let mut h = build_tar_ustar_seed("bomb.bin", b"", b'0');
        // Huge octal size
        h[124..136].copy_from_slice(b"77777777777\0");
        h
    };
    let tar_bad_octal = {
        let mut h = build_tar_ustar_seed("bad.bin", b"", b'0');
        h[124..136].copy_from_slice(b"not_an_octal");
        h
    };
    let tar_base256 = {
        let mut h = build_tar_ustar_seed("b256.bin", b"", b'0');
        h[124] = 0x80;
        for b in &mut h[125..136] {
            *b = 0xFF;
        }
        h
    };

    let sevenz_ok = build_sevenz_seed();
    let sevenz_huge = {
        let mut v = sevenz_ok.clone();
        v[12..20].copy_from_slice(&(u64::MAX / 2).to_le_bytes());
        v[20..28].copy_from_slice(&(u64::MAX / 2).to_le_bytes());
        v
    };

    let tar_formats = [
        ArchiveFormat::Tar,
        ArchiveFormat::TarGz,
        ArchiveFormat::TarBz2,
        ArchiveFormat::TarXz,
        ArchiveFormat::TarZst,
    ];

    let mut total_tar = 0usize;
    let tar_crafted = [
        tar_ok.clone(),
        tar_trav,
        tar_bomb,
        tar_bad_octal,
        tar_base256,
    ];
    for i in 0..(tar_crafted.len() + 2000) {
        let buf = if i < tar_crafted.len() {
            tar_crafted[i].clone()
        } else {
            match i % 4 {
                0 => rng.mutate_buffer(&tar_ok),
                1 => {
                    let mut v = tar_ok.clone();
                    v.truncate(rng.usize_range(v.len()));
                    v
                }
                2 => rng.gen_vec(1024),
                _ => {
                    let mut v = vec![0x1f, 0x8b, 0x08, 0x00];
                    v.extend_from_slice(&rng.gen_vec(128));
                    v
                }
            }
        };
        let fmt = tar_formats[i % tar_formats.len()];
        fs::write(path, &buf).unwrap();
        let res = catch_unwind(AssertUnwindSafe(|| {
            #[cfg(feature = "tar")]
            {
                let _ = unpackr::archive::TarInspector::inspect(path);
                let _ = unpackr::archive::TarInspector::inspect_with_format(path, fmt);
            }
            let _ = ArchiveInspector::inspect(path);
        }));
        assert!(
            res.is_ok(),
            "PANIC on TAR iter={i} fmt={fmt:?} len={}",
            buf.len()
        );
        total_tar += 1;
    }

    let mut total_7z = 0usize;
    let sevenz_crafted = [sevenz_ok.clone(), sevenz_huge];
    for i in 0..(sevenz_crafted.len() + 2000) {
        let buf = if i < sevenz_crafted.len() {
            sevenz_crafted[i].clone()
        } else {
            match i % 3 {
                0 => rng.mutate_buffer(&sevenz_ok),
                1 => {
                    let mut v = SEVENZ_SIGNATURE.to_vec();
                    v.extend_from_slice(&rng.gen_vec(256));
                    v
                }
                _ => rng.gen_vec(256),
            }
        };
        fs::write(path, &buf).unwrap();
        let res = catch_unwind(AssertUnwindSafe(|| {
            #[cfg(feature = "sevenz")]
            {
                let _ = unpackr::archive::SevenZInspector::inspect(path);
                let _ = unpackr::archive::SevenZInspector::inspect_with_password(path, Some(b"pw"));
            }
            let _ = ArchiveInspector::inspect(path);
        }));
        assert!(res.is_ok(), "PANIC on 7z iter={i} len={}", buf.len());
        total_7z += 1;
    }

    let elapsed = start.elapsed();
    eprintln!(
        "[fuzz_tar_and_sevenz] tar={} sevenz={} elapsed={:.2}s",
        total_tar,
        total_7z,
        elapsed.as_secs_f64()
    );
    assert!(
        elapsed < Duration::from_secs(60),
        "TAR/7z mutation barrage took too long: {:?}",
        elapsed
    );
}

#[test]
fn fuzz_sanitize_path_and_selection_matcher() {
    let start = Instant::now();
    let mut rng = Rng::new(0x5041_5448_474C_4F42);
    let dest = tempdir().unwrap();

    // 1. Targeted adversarial path corpus
    let deep_nested = "a/".repeat(500) + "leaf.txt";
    let very_long = "x".repeat(10_000);
    let adversarial_paths: Vec<String> = vec![
        "".into(),
        ".".into(),
        "./".into(),
        "..".into(),
        "../secret".into(),
        "a/../../secret".into(),
        "a\\..\\..\\secret".into(),
        "/etc/passwd".into(),
        "\\windows\\system32\\cmd.exe".into(),
        "C:\\Windows\\System32".into(),
        "a\0b.txt".into(),
        "\0".into(),
        "file:ads".into(),
        "dir/file:stream:$DATA".into(),
        "CON".into(),
        "NUL".into(),
        "PRN".into(),
        "AUX".into(),
        "COM0".into(),
        "COM9.txt".into(),
        "LPT0".into(),
        "LPT9 .dat".into(),
        "CONIN$".into(),
        "CONOUT$".into(),
        ".unpackr/manifest.json".into(),
        "sub/.UNPACKR/evil".into(),
        ".Unpackr".into(),
        "a<b>c\"d|e?f*g".into(),
        "ctrl\x01\x07\x1fname".into(),
        "repl\u{FFFD}char.txt".into(),
        "rtl_\u{202E}gpj.exe".into(),
        "combining_e\u{0301}a\u{0300}.txt".into(),
        "zwj_\u{200D}_name.txt".into(),
        "emoji_🦀🔥.bin".into(),
        deep_nested,
        very_long,
    ];

    let tokens = [
        "",
        ".",
        "..",
        "/",
        "\\",
        "a",
        "b.txt",
        "CON",
        "NUL",
        "COM0",
        "LPT0",
        "CONIN$",
        ".unpackr",
        "foo:bar",
        "a\0b",
        "e\u{0301}",
        "\u{202E}",
        "\u{FFFD}",
        "*",
        "?",
    ];

    let mut path_count = 0usize;
    for i in 0..(adversarial_paths.len() + 4000) {
        let raw = if i < adversarial_paths.len() {
            adversarial_paths[i].clone()
        } else {
            let parts = 1 + rng.usize_range(8);
            (0..parts)
                .map(|_| tokens[rng.usize_range(tokens.len())])
                .collect::<Vec<_>>()
                .join(if i % 2 == 0 { "/" } else { "\\" })
        };

        let res = catch_unwind(AssertUnwindSafe(|| {
            if let Ok(sanitized) = sanitize_entry_path(&raw) {
                assert!(
                    !sanitized.is_absolute(),
                    "absolute sanitized path for {raw:?}"
                );
                for comp in sanitized.components() {
                    match comp {
                        Component::Normal(seg) => {
                            let s = seg.to_string_lossy();
                            assert!(
                                !s.eq_ignore_ascii_case(".unpackr"),
                                "reserved .unpackr bypassed for {raw:?}"
                            );
                        }
                        other => panic!("forbidden component {other:?} for {raw:?}"),
                    }
                }
                if let Ok(resolved) = resolve_safe_dest(dest.path(), &sanitized) {
                    assert!(
                        resolved.starts_with(dest.path()),
                        "resolved {resolved:?} escaped dest for {raw:?}"
                    );
                }
            }
        }));
        assert!(res.is_ok(), "PANIC on sanitize_entry_path iter={i}");
        path_count += 1;
    }

    // 2. Pathological nested glob patterns
    let long_glob = "*".repeat(120) + ".txt";
    let deep_glob = "*/".repeat(80) + "*.rs";
    let adversarial_globs: Vec<String> = vec![
        "".into(),
        "*".into(),
        "**".into(),
        "**/**/**/**/**".into(),
        "{a,{b,{c,{d,e}}}}".into(),
        "[a-z][0-9][!a-z]".into(),
        "[unclosed".into(),
        "{unclosed".into(),
        "trailing\\".into(),
        "a/**/b/**/c/*[0-9]*.{txt,rs,bin}".into(),
        long_glob,
        deep_glob,
    ];
    let glob_tokens = [
        "*", "**", "?", "/", "\\", "[", "]", "{", "}", ",", "a", "z", "0", ".", "!",
    ];
    let candidates = [
        "a/b/c/d.txt",
        "dir/sub/file[1].rs",
        "foo\\bar\\baz.bin",
        "",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.txt",
    ];

    let mut glob_count = 0usize;
    for i in 0..(adversarial_globs.len() + 2000) {
        let pat = if i < adversarial_globs.len() {
            adversarial_globs[i].clone()
        } else {
            let parts = rng.usize_range(16);
            (0..parts)
                .map(|_| glob_tokens[rng.usize_range(glob_tokens.len())])
                .collect::<String>()
        };
        let res = catch_unwind(AssertUnwindSafe(|| {
            if let Ok(matcher) = SelectionMatcher::compile(std::slice::from_ref(&pat), &[]) {
                for c in candidates {
                    let _ = matcher.matches(c);
                }
            }
            if let Ok(matcher) = SelectionMatcher::compile(&[], std::slice::from_ref(&pat)) {
                for c in candidates {
                    let _ = matcher.matches(c);
                }
            }
        }));
        assert!(
            res.is_ok(),
            "PANIC on SelectionMatcher iter={i} pat={pat:?}"
        );
        glob_count += 1;
    }

    let elapsed = start.elapsed();
    eprintln!(
        "[fuzz_path_and_glob] paths={} globs={} elapsed={:.2}s",
        path_count,
        glob_count,
        elapsed.as_secs_f64()
    );
    assert!(
        elapsed < Duration::from_secs(30),
        "path/glob barrage took too long: {:?}",
        elapsed
    );
}

// ---------------------------------------------------------------------------
// 2. Repeated SIGKILL crash-recovery stress (Unix)
// ---------------------------------------------------------------------------

#[cfg(unix)]
mod sigkill_stress {
    use super::*;
    use std::process::{Child, Command};
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod as ZipMethod, ZipWriter};

    fn rar_available() -> bool {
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
            let name = format!("entry_{:02}.bin", i);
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
        let out = cmd.output().expect("Failed to execute `rar`");
        assert!(
            out.status.success(),
            "`rar` failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        expected
    }

    fn create_large_zip_for_tail_truncate(
        archive_path: &Path,
        file_count: usize,
        file_size: usize,
    ) -> Vec<(String, Vec<u8>)> {
        let file = File::create(archive_path).unwrap();
        let mut zip = ZipWriter::new(file);
        let mut expected = Vec::with_capacity(file_count);

        for i in 0..file_count {
            let name = format!("tt_{:03}.bin", i);
            let data = deterministic_payload((i as u8).wrapping_add(11), file_size);
            let opts = SimpleFileOptions::default().compression_method(ZipMethod::Deflated);
            zip.start_file(&name, opts).unwrap();
            zip.write_all(&data).unwrap();
            expected.push((name, data));
        }
        zip.finish().unwrap();
        expected
    }

    fn kill_child(child: &mut Child) -> bool {
        let still_running = child.try_wait().expect("try_wait failed").is_none();
        unsafe {
            libc::kill(child.id() as i32, libc::SIGKILL);
        }
        let _ = child.wait();
        still_running
    }

    fn verify_json_pass(bin_path: &str, dest_dir: &Path) {
        let out = Command::new(bin_path)
            .args(["verify", dest_dir.to_str().unwrap(), "--json"])
            .output()
            .expect("Failed to execute verify --json");
        assert!(
            out.status.success(),
            "verify --json failed: stderr={} stdout={}",
            String::from_utf8_lossy(&out.stderr),
            String::from_utf8_lossy(&out.stdout)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        let parsed: serde_json::Value = serde_json::from_str(&stdout)
            .unwrap_or_else(|e| panic!("verify --json invalid JSON: {e}\n{stdout}"));
        let pass = parsed["status"].as_str() == Some("PASS")
            || parsed["passed"].as_bool() == Some(true)
            || parsed["integrity_status"].as_str() == Some("PASS")
            || parsed["failures"].as_array().is_some_and(|a| a.is_empty());
        assert!(pass, "verify --json did not indicate PASS: {parsed}");
    }

    fn verify_files_match(dest_dir: &Path, expected: &[(String, Vec<u8>)]) {
        for (name, data) in expected {
            let p = dest_dir.join(name);
            let actual = fs::read(&p).unwrap_or_else(|e| panic!("Missing {p:?}: {e}"));
            assert_eq!(actual.len(), data.len(), "Size mismatch for {name}");
            assert_eq!(actual, *data, "Content mismatch for {name}");
        }
    }

    #[test]
    fn stress_sigkill_rar5_reclaimed_repeated_cycles() {
        if !rar_available() {
            eprintln!("Skipping RAR5 reclaimed SIGKILL stress: `rar` not found");
            return;
        }
        let start = Instant::now();
        let bin_path = env!("CARGO_BIN_EXE_unpackr");

        for (cycle, target_reclaimed) in [1usize, 2, 3].into_iter().enumerate() {
            let work = tempdir().unwrap();
            let src = work.path().join("src");
            let dest = work.path().join("dest");
            fs::create_dir_all(&src).unwrap();
            fs::create_dir_all(&dest).unwrap();

            let archive = work.path().join("nonsolid.rar");
            let expected = create_rar5_archive(&archive, &src, false, 6, 4 * 1024 * 1024);

            let mut child = Command::new(bin_path)
                .args([
                    "extract",
                    archive.to_str().unwrap(),
                    dest.to_str().unwrap(),
                    "--reclaim-archive",
                    "--yes",
                ])
                .spawn()
                .expect("Failed to spawn unpackr");

            let manifest_path = dest.join(".unpackr/manifest.json");
            let wait_start = Instant::now();
            let mut killed_at_reclaimed = 0usize;
            while wait_start.elapsed() < Duration::from_secs(20) {
                if let Ok(content) = fs::read_to_string(&manifest_path) {
                    if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&content) {
                        if let Some(entries) = parsed["entries"].as_object() {
                            let rc = entries
                                .values()
                                .filter(|e| {
                                    e.get("state").and_then(|s| s.as_str()) == Some("Reclaimed")
                                })
                                .count();
                            if rc >= target_reclaimed {
                                killed_at_reclaimed = rc;
                                break;
                            }
                        }
                    }
                }
                if let Ok(Some(st)) = child.try_wait() {
                    panic!(
                        "Cycle {cycle}: child exited early ({st}) before target_reclaimed={target_reclaimed}"
                    );
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            assert!(
                killed_at_reclaimed >= target_reclaimed,
                "Cycle {cycle}: timed out waiting for {target_reclaimed} reclaimed entries"
            );
            let was_running = kill_child(&mut child);
            assert!(
                was_running,
                "Cycle {cycle}: child already exited before SIGKILL"
            );

            // Confirm manifest integrity after SIGKILL
            let manifest_str = fs::read_to_string(&manifest_path).unwrap();
            let parsed: serde_json::Value = serde_json::from_str(&manifest_str)
                .expect("Manifest must be valid JSON after SIGKILL");
            assert_eq!(parsed["version"], 1);

            let resume = Command::new(bin_path)
                .args([
                    "resume",
                    dest.to_str().unwrap(),
                    "--reclaim-archive",
                    "--yes",
                ])
                .output()
                .expect("Failed to resume");
            assert!(
                resume.status.success(),
                "Cycle {cycle}: resume failed: {}",
                String::from_utf8_lossy(&resume.stderr)
            );

            verify_files_match(&dest, &expected);
            verify_json_pass(bin_path, &dest);
            eprintln!(
                "[rar5_reclaimed_sigkill] cycle={cycle} killed_at_reclaimed={killed_at_reclaimed} OK"
            );
        }

        eprintln!(
            "[rar5_reclaimed_sigkill] 3 cycles elapsed={:.2}s",
            start.elapsed().as_secs_f64()
        );
    }

    #[test]
    fn stress_sigkill_rar5_solid_repeated_cycles() {
        if !rar_available() {
            eprintln!("Skipping RAR5 solid SIGKILL stress: `rar` not found");
            return;
        }
        let start = Instant::now();
        let bin_path = env!("CARGO_BIN_EXE_unpackr");

        for (cycle, target_progress) in [1usize, 2].into_iter().enumerate() {
            let work = tempdir().unwrap();
            let src = work.path().join("src");
            let dest = work.path().join("dest");
            fs::create_dir_all(&src).unwrap();
            fs::create_dir_all(&dest).unwrap();

            let archive = work.path().join("solid.rar");
            let expected = create_rar5_archive(&archive, &src, true, 6, 4 * 1024 * 1024);

            let mut child = Command::new(bin_path)
                .args(["extract", archive.to_str().unwrap(), dest.to_str().unwrap()])
                .spawn()
                .expect("Failed to spawn unpackr");

            let manifest_path = dest.join(".unpackr/manifest.json");
            let wait_start = Instant::now();
            let mut killed_at = 0usize;
            while wait_start.elapsed() < Duration::from_secs(20) {
                if let Ok(content) = fs::read_to_string(&manifest_path) {
                    if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&content) {
                        if let Some(entries) = parsed["entries"].as_object() {
                            let pc = entries
                                .values()
                                .filter(|e| {
                                    e.get("state").and_then(|s| s.as_str()) != Some("Pending")
                                })
                                .count();
                            if pc >= target_progress {
                                killed_at = pc;
                                break;
                            }
                        }
                    }
                }
                if let Ok(Some(st)) = child.try_wait() {
                    panic!(
                        "Cycle {cycle}: solid child exited early ({st}) before target_progress={target_progress}"
                    );
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            assert!(
                killed_at >= target_progress,
                "Cycle {cycle}: timed out waiting for {target_progress} progressed entries"
            );
            let was_running = kill_child(&mut child);
            assert!(
                was_running,
                "Cycle {cycle}: solid child already exited before SIGKILL"
            );

            let manifest_str = fs::read_to_string(&manifest_path).unwrap();
            let parsed: serde_json::Value = serde_json::from_str(&manifest_str)
                .expect("Manifest must be valid JSON after SIGKILL");
            assert_eq!(parsed["version"], 1);

            let resume = Command::new(bin_path)
                .args(["resume", dest.to_str().unwrap()])
                .output()
                .expect("Failed to resume solid RAR5");
            assert!(
                resume.status.success(),
                "Cycle {cycle}: solid resume failed: {}",
                String::from_utf8_lossy(&resume.stderr)
            );

            verify_files_match(&dest, &expected);
            verify_json_pass(bin_path, &dest);
            eprintln!("[rar5_solid_sigkill] cycle={cycle} killed_at_progressed={killed_at} OK");
        }

        eprintln!(
            "[rar5_solid_sigkill] 2 cycles elapsed={:.2}s",
            start.elapsed().as_secs_f64()
        );
    }

    #[test]
    fn stress_sigkill_zip_tail_truncate_after_cd_truncated() {
        let start = Instant::now();
        let bin_path = env!("CARGO_BIN_EXE_unpackr");

        for (cycle, fraction) in [(0usize, 0.99f64), (1usize, 0.60f64)] {
            let work = tempdir().unwrap();
            let dest = work.path().join("dest");
            fs::create_dir_all(&dest).unwrap();

            let archive = work.path().join("tt.zip");
            let expected = create_large_zip_for_tail_truncate(&archive, 60, 512 * 1024);
            let original_size = fs::metadata(&archive).unwrap().len();
            let threshold = (original_size as f64 * fraction) as u64;

            let mut child = Command::new(bin_path)
                .args([
                    "extract",
                    archive.to_str().unwrap(),
                    dest.to_str().unwrap(),
                    "--reclaim-archive",
                    "--reclaim-mode",
                    "tail-truncate",
                    "--yes",
                ])
                .spawn()
                .expect("Failed to spawn unpackr tail-truncate");

            let manifest_path = dest.join(".unpackr/manifest.json");
            let wait_start = Instant::now();
            let mut observed_offset: Option<u64> = None;

            while wait_start.elapsed() < Duration::from_secs(20) {
                if let Ok(content) = fs::read_to_string(&manifest_path) {
                    if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&content) {
                        if let Some(off) = parsed["tail_truncated_offset"].as_u64() {
                            if off <= threshold && off > 0 {
                                observed_offset = Some(off);
                                break;
                            }
                        }
                    }
                }
                if let Ok(Some(st)) = child.try_wait() {
                    panic!(
                        "Cycle {cycle}: tail-truncate child exited early ({st}) before tail_truncated_offset <= {threshold} (orig={original_size})"
                    );
                }
                std::thread::sleep(Duration::from_millis(1));
            }

            let off = observed_offset.unwrap_or_else(|| {
                let _ = kill_child(&mut child);
                panic!(
                    "Cycle {cycle}: timed out waiting for tail_truncated_offset <= {threshold} (orig={original_size})"
                );
            });
            let was_running = kill_child(&mut child);
            assert!(
                was_running,
                "Cycle {cycle}: tail-truncate child already exited before SIGKILL"
            );

            // Confirm manifest is valid JSON and tail_truncated_offset persisted
            let manifest_str = fs::read_to_string(&manifest_path).unwrap();
            let parsed: serde_json::Value = serde_json::from_str(&manifest_str)
                .expect("Manifest must be valid JSON after SIGKILL");
            assert_eq!(parsed["version"], 1);
            let persisted_off = parsed["tail_truncated_offset"]
                .as_u64()
                .expect("tail_truncated_offset must remain non-null after SIGKILL");
            assert!(persisted_off < original_size);

            let resume = Command::new(bin_path)
                .args([
                    "resume",
                    dest.to_str().unwrap(),
                    "--reclaim-archive",
                    "--reclaim-mode",
                    "tail-truncate",
                    "--yes",
                ])
                .output()
                .expect("Failed to resume tail-truncate");
            assert!(
                resume.status.success(),
                "Cycle {cycle}: tail-truncate resume failed: {}",
                String::from_utf8_lossy(&resume.stderr)
            );

            verify_files_match(&dest, &expected);
            verify_json_pass(bin_path, &dest);
            eprintln!(
                "[zip_tail_truncate_sigkill] cycle={cycle} orig={original_size} killed_offset={off} persisted={persisted_off} OK"
            );
        }

        eprintln!(
            "[zip_tail_truncate_sigkill] 2 cycles elapsed={:.2}s",
            start.elapsed().as_secs_f64()
        );
    }
}
