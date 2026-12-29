//! Pure-Rust streaming decryptors for encrypted ZIP entries:
//!
//! - **ZipCrypto** (PKWARE traditional encryption, APPNOTE §6.1): zero extra dependencies,
//!   reuses `crc32fast`.
//! - **WinZip AES (AE-1 / AE-2)** (`#[cfg(feature = "zip-aes")]`): reuses `rars`'s already-locked
//!   RustCrypto majors (`aes 0.9`, `hmac 0.13`, `sha1 0.11`, `zeroize 1.8`) with zero duplicate
//!   crate versions, PBKDF2-HMAC-SHA1 (1000 iterations), **little-endian** counter AES-CTR
//!   starting at 1, and HMAC-SHA1-80 authentication tag verification on finalize.

use anyhow::{bail, Result};
use std::io::{self, Read};

/// WinZip AES extra field tag (`0x9901`).
pub const WINZIP_AES_EXTRA_TAG: u16 = 0x9901;
/// WinZip AES header version (AE-1 preserves CRC-32; AE-2 zeroes CRC-32).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum WinZipAesVersion {
    /// AE-1: CRC-32 is stored in the ZIP header.
    Ae1 = 1,
    /// AE-2: CRC-32 field MUST be 0; integrity relies on HMAC-SHA1-80.
    Ae2 = 2,
}

impl WinZipAesVersion {
    pub fn from_u16(code: u16) -> Result<Self> {
        match code {
            1 => Ok(Self::Ae1),
            2 => Ok(Self::Ae2),
            other => bail!(
                "Unsupported WinZip AES version: {} (expected 1 or 2)",
                other
            ),
        }
    }

    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

/// WinZip AES key strength code from extra field `0x9901`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum WinZipAesStrength {
    Aes128 = 1,
    Aes192 = 2,
    Aes256 = 3,
}

impl WinZipAesStrength {
    pub fn from_u8(code: u8) -> Result<Self> {
        match code {
            1 => Ok(Self::Aes128),
            2 => Ok(Self::Aes192),
            3 => Ok(Self::Aes256),
            other => bail!(
                "Unsupported WinZip AES key strength: {} (expected 1=128, 2=192, or 3=256)",
                other
            ),
        }
    }

    pub fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn key_len(self) -> usize {
        match self {
            Self::Aes128 => 16,
            Self::Aes192 => 24,
            Self::Aes256 => 32,
        }
    }

    pub fn salt_len(self) -> usize {
        self.key_len() / 2
    }
}

/// Parsed WinZip AES metadata from ZIP extra field tag `0x9901`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WinZipAesInfo {
    pub version: WinZipAesVersion,
    pub strength: WinZipAesStrength,
    /// Actual underlying ZIP compression method (e.g. 0 = Stored, 8 = Deflate).
    pub actual_method: u16,
}

impl WinZipAesInfo {
    /// Parses extra field `0x9901` from a ZIP Central Directory or Local File Header extra buffer.
    pub fn parse_from_extra(extra_buf: &[u8]) -> Result<Option<Self>> {
        let mut pos = 0usize;
        while pos + 4 <= extra_buf.len() {
            let tag = u16::from_le_bytes([extra_buf[pos], extra_buf[pos + 1]]);
            let size = u16::from_le_bytes([extra_buf[pos + 2], extra_buf[pos + 3]]) as usize;
            pos += 4;
            if pos + size > extra_buf.len() {
                break;
            }
            if tag == WINZIP_AES_EXTRA_TAG {
                if size < 7 {
                    bail!(
                        "Truncated WinZip AES extra field (0x9901): {} bytes (expected >= 7)",
                        size
                    );
                }
                let data = &extra_buf[pos..pos + size];
                let version = WinZipAesVersion::from_u16(u16::from_le_bytes([data[0], data[1]]))?;
                if &data[2..4] != b"AE" {
                    bail!(
                        "Invalid WinZip AES vendor ID: {:?} (expected b\"AE\")",
                        &data[2..4]
                    );
                }
                let strength = WinZipAesStrength::from_u8(data[4])?;
                let actual_method = u16::from_le_bytes([data[5], data[6]]);
                return Ok(Some(Self {
                    version,
                    strength,
                    actual_method,
                }));
            }
            pos += size;
        }
        Ok(None)
    }

    /// Overhead bytes wrapping the compressed ciphertext: `salt_len + 2 (pwd_verify) + 10 (hmac)`.
    pub fn framing_overhead(self) -> u64 {
        (self.strength.salt_len() + 2 + WINZIP_AES_AUTH_TAG_LEN) as u64
    }
}

/// Length in bytes of the trailing WinZip AES HMAC-SHA1 authentication tag.
pub const WINZIP_AES_AUTH_TAG_LEN: usize = 10;
/// Length in bytes of the classic PKWARE ZipCrypto encryption header.
pub const ZIPCRYPTO_HEADER_LEN: usize = 12;

/// Encryption scheme discovered for an individual ZIP entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZipEncryptionInfo {
    None,
    /// Traditional PKWARE ZipCrypto encryption.
    ZipCrypto {
        /// Expected check byte (CRC-32 high byte, or mod_time high byte for data descriptors).
        check_byte: u8,
    },
    /// WinZip AES (AE-1 or AE-2).
    WinZipAes(WinZipAesInfo),
}

/// Constant-time slice equality check for password verification and MAC tags.
#[cfg(feature = "zip-aes")]
#[inline]
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Single-byte CRC-32 update matching PKWARE APPNOTE §6.1 (`update_keys`).
#[inline]
fn crc32_update_byte(crc: u32, byte: u8) -> u32 {
    let mut hasher = crc32fast::Hasher::new_with_initial(!crc);
    hasher.update(&[byte]);
    !hasher.finalize()
}

/// Pure-Rust streaming decryptor for traditional PKWARE ZipCrypto (APPNOTE §6.1).
pub struct ZipCryptoDecryptor {
    keys: [u32; 3],
}

impl Drop for ZipCryptoDecryptor {
    fn drop(&mut self) {
        for word in &mut self.keys {
            // SAFETY: `word` is a valid, aligned mutable reference to stack/struct memory.
            unsafe { std::ptr::write_volatile(word, 0) };
        }
    }
}

impl ZipCryptoDecryptor {
    /// Initializes key state from `password` without consuming the 12-byte header.
    pub fn from_password(password: &[u8]) -> Self {
        let mut dec = Self {
            keys: [0x1234_5678, 0x2345_6789, 0x3456_7890],
        };
        for &b in password {
            dec.update_keys(b);
        }
        dec
    }

    /// Initializes and verifies the 12-byte ZipCrypto encryption header against `check_byte`.
    ///
    /// For entries with a data descriptor (GP flag bit 3), `check_byte` is `(mod_time >> 8) as u8`;
    /// otherwise it is `(crc32 >> 24) as u8`.
    pub fn new(
        password: &[u8],
        header: &[u8; ZIPCRYPTO_HEADER_LEN],
        check_byte: u8,
    ) -> Result<Self> {
        let mut dec = Self::from_password(password);
        let mut plain = *header;
        dec.decrypt_in_place(&mut plain);
        let got = plain[ZIPCRYPTO_HEADER_LEN - 1];
        for b in &mut plain {
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        if got != check_byte {
            bail!(
                "Invalid ZIP password (ZipCrypto header check byte mismatch: expected 0x{:02X}, got 0x{:02X})",
                check_byte,
                got
            );
        }
        Ok(dec)
    }

    #[inline]
    fn keystream_byte(&self) -> u8 {
        let temp = (self.keys[2] | 2) as u16;
        ((temp.wrapping_mul(temp ^ 1)) >> 8) as u8
    }

    #[inline]
    fn update_keys(&mut self, plaintext_byte: u8) {
        self.keys[0] = crc32_update_byte(self.keys[0], plaintext_byte);
        self.keys[1] = self.keys[1].wrapping_add(self.keys[0] & 0xFF);
        self.keys[1] = self.keys[1].wrapping_mul(134_775_813).wrapping_add(1);
        self.keys[2] = crc32_update_byte(self.keys[2], (self.keys[1] >> 24) as u8);
    }

    /// Decrypts `buf` in place and advances the ZipCrypto stream state.
    pub fn decrypt_in_place(&mut self, buf: &mut [u8]) {
        for byte in buf.iter_mut() {
            let plain = *byte ^ self.keystream_byte();
            self.update_keys(plain);
            *byte = plain;
        }
    }
}

/// Streaming `Read` adapter that decrypts a ZipCrypto-encrypted ZIP payload.
pub struct ZipCryptoReader<R: Read> {
    inner: R,
    decryptor: ZipCryptoDecryptor,
    remaining: u64,
    bytes_read: u64,
}

impl<R: Read> ZipCryptoReader<R> {
    /// Reads and verifies the 12-byte ZipCrypto header from `inner`, then yields decrypted payload bytes.
    pub fn open(
        mut inner: R,
        compressed_size: u64,
        password: &[u8],
        check_byte: u8,
    ) -> Result<Self> {
        if compressed_size < ZIPCRYPTO_HEADER_LEN as u64 {
            bail!(
                "Truncated ZipCrypto entry: compressed size {} < 12-byte header",
                compressed_size
            );
        }
        let mut header = [0u8; ZIPCRYPTO_HEADER_LEN];
        inner.read_exact(&mut header)?;
        let decryptor = ZipCryptoDecryptor::new(password, &header, check_byte)?;
        Ok(Self {
            inner,
            decryptor,
            remaining: compressed_size - ZIPCRYPTO_HEADER_LEN as u64,
            bytes_read: ZIPCRYPTO_HEADER_LEN as u64,
        })
    }

    /// Total raw archive bytes consumed from `inner` (including the 12-byte header).
    pub fn bytes_read(&self) -> u64 {
        self.bytes_read
    }

    pub fn into_inner(self) -> R {
        self.inner
    }
}

impl<R: Read> Read for ZipCryptoReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 || buf.is_empty() {
            return Ok(0);
        }
        let max_len = (buf.len() as u64).min(self.remaining) as usize;
        let n = self.inner.read(&mut buf[..max_len])?;
        if n > 0 {
            self.decryptor.decrypt_in_place(&mut buf[..n]);
            self.remaining -= n as u64;
            self.bytes_read += n as u64;
        }
        Ok(n)
    }
}

// ---------------------------------------------------------------------------
// WinZip AES (AE-1 / AE-2) using rars's already-locked RustCrypto majors
// ---------------------------------------------------------------------------

#[cfg(feature = "zip-aes")]
mod winzip_aes {
    use super::*;
    use aes::cipher::{BlockCipherEncrypt, KeyInit};
    use aes::{Aes128, Aes192, Aes256};
    use hmac::{Hmac, Mac};
    use sha1::Sha1;
    use zeroize::Zeroize;

    type HmacSha1 = Hmac<Sha1>;

    const PBKDF2_ITERATIONS: u32 = 1000;

    /// PBKDF2-HMAC-SHA1 (RFC 2898 §5.2) producing `out.len()` derived bytes.
    pub(super) fn pbkdf2_hmac_sha1(password: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) {
        const HLEN: usize = 20;
        let mut block_index: u32 = 1;
        let mut written = 0usize;

        while written < out.len() {
            let mut mac = <HmacSha1 as KeyInit>::new_from_slice(password)
                .expect("HMAC-SHA1 accepts any key length");
            mac.update(salt);
            mac.update(&block_index.to_be_bytes());
            let mut u: [u8; HLEN] = mac.finalize().into_bytes().into();
            let mut t = u;

            for _ in 1..iterations {
                let mut mac = <HmacSha1 as KeyInit>::new_from_slice(password)
                    .expect("HMAC-SHA1 accepts any key length");
                mac.update(&u);
                u = mac.finalize().into_bytes().into();
                for i in 0..HLEN {
                    t[i] ^= u[i];
                }
            }

            let take = (out.len() - written).min(HLEN);
            out[written..written + take].copy_from_slice(&t[..take]);
            u.zeroize();
            t.zeroize();
            written += take;
            block_index = block_index
                .checked_add(1)
                .expect("PBKDF2 block counter overflow");
        }
    }

    enum AesCipher {
        Aes128(Box<Aes128>),
        Aes192(Box<Aes192>),
        Aes256(Box<Aes256>),
    }

    impl AesCipher {
        fn new(strength: WinZipAesStrength, key: &[u8]) -> Self {
            match strength {
                WinZipAesStrength::Aes128 => {
                    let k: [u8; 16] = key.try_into().expect("16-byte AES-128 key");
                    Self::Aes128(Box::new(Aes128::new(&k.into())))
                }
                WinZipAesStrength::Aes192 => {
                    let k: [u8; 24] = key.try_into().expect("24-byte AES-192 key");
                    Self::Aes192(Box::new(Aes192::new(&k.into())))
                }
                WinZipAesStrength::Aes256 => {
                    let k: [u8; 32] = key.try_into().expect("32-byte AES-256 key");
                    Self::Aes256(Box::new(Aes256::new(&k.into())))
                }
            }
        }

        fn encrypt_counter_block(&self, counter_le: [u8; 16]) -> [u8; 16] {
            let mut block = counter_le.into();
            match self {
                Self::Aes128(c) => c.encrypt_block(&mut block),
                Self::Aes192(c) => c.encrypt_block(&mut block),
                Self::Aes256(c) => c.encrypt_block(&mut block),
            }
            block.into()
        }
    }

    /// Pure-Rust WinZip AES (AE-1/AE-2) streaming decryptor with HMAC-SHA1-80 verification.
    ///
    /// Uses **little-endian** 128-bit AES-CTR counter starting at `1`, per WinZip AE-x spec.
    pub struct WinZipAesDecryptor {
        cipher: AesCipher,
        mac: HmacSha1,
        counter: u128,
        keystream: [u8; 16],
        keystream_pos: usize,
        enc_key_buf: Vec<u8>,
        mac_key_buf: Vec<u8>,
    }

    impl Drop for WinZipAesDecryptor {
        fn drop(&mut self) {
            self.keystream.zeroize();
            self.enc_key_buf.zeroize();
            self.mac_key_buf.zeroize();
            self.counter.zeroize();
        }
    }

    impl WinZipAesDecryptor {
        /// Derives keys via PBKDF2-HMAC-SHA1 (1000 rounds) and checks the 2-byte password verifier.
        pub fn new(
            strength: WinZipAesStrength,
            password: &[u8],
            salt: &[u8],
            password_verify: &[u8; 2],
        ) -> Result<Self> {
            let expected_salt_len = strength.salt_len();
            if salt.len() != expected_salt_len {
                bail!(
                    "Invalid WinZip AES salt length: {} (expected {})",
                    salt.len(),
                    expected_salt_len
                );
            }
            let key_len = strength.key_len();
            let mut derived = vec![0u8; key_len * 2 + 2];
            pbkdf2_hmac_sha1(password, salt, PBKDF2_ITERATIONS, &mut derived);

            let verify_ok = ct_eq(&derived[key_len * 2..], password_verify);
            if !verify_ok {
                derived.zeroize();
                bail!("Invalid ZIP password (WinZip AES verification bytes mismatch)");
            }

            let enc_key_buf = derived[..key_len].to_vec();
            let mac_key_buf = derived[key_len..key_len * 2].to_vec();
            derived.zeroize();

            let cipher = AesCipher::new(strength, &enc_key_buf);
            let mac = <HmacSha1 as KeyInit>::new_from_slice(&mac_key_buf)
                .expect("HMAC-SHA1 accepts any key length");

            Ok(Self {
                cipher,
                mac,
                counter: 1,
                keystream: [0u8; 16],
                keystream_pos: 16,
                enc_key_buf,
                mac_key_buf,
            })
        }

        /// Feeds ciphertext into HMAC-SHA1 and decrypts `buf` in place using LE AES-CTR.
        pub fn decrypt_in_place(&mut self, buf: &mut [u8]) {
            self.mac.update(buf);
            for byte in buf.iter_mut() {
                if self.keystream_pos >= 16 {
                    self.keystream = self
                        .cipher
                        .encrypt_counter_block(self.counter.to_le_bytes());
                    self.counter = self.counter.wrapping_add(1);
                    self.keystream_pos = 0;
                }
                *byte ^= self.keystream[self.keystream_pos];
                self.keystream_pos += 1;
            }
        }

        /// Finalizes HMAC-SHA1 and verifies the first 10 bytes against `expected_tag` in constant time.
        pub fn finalize_and_verify(
            mut self,
            expected_tag: &[u8; WINZIP_AES_AUTH_TAG_LEN],
        ) -> Result<()> {
            let mac = std::mem::replace(
                &mut self.mac,
                <HmacSha1 as KeyInit>::new_from_slice(&[]).expect("empty hmac key"),
            );
            let mut full = mac.finalize().into_bytes();
            let ok = ct_eq(&full[..WINZIP_AES_AUTH_TAG_LEN], expected_tag);
            full.zeroize();
            if !ok {
                bail!("WinZip AES HMAC-SHA1-80 authentication tag mismatch (corrupt data or wrong password)");
            }
            Ok(())
        }
    }

    /// Streaming `Read` adapter that decrypts a WinZip AES entry and verifies its 10-byte HMAC footer at EOF.
    pub struct WinZipAesReader<R: Read> {
        inner: R,
        decryptor: Option<WinZipAesDecryptor>,
        remaining_ciphertext: u64,
        bytes_read: u64,
        auth_verified: bool,
    }

    impl<R: Read> WinZipAesReader<R> {
        /// Reads the salt + 2-byte password verifier header from `inner`, derives keys,
        /// and yields decrypted bytes bounded to the ciphertext region.
        ///
        /// When EOF is reached, reads the trailing 10-byte HMAC-SHA1-80 authentication tag and
        /// fails with `io::ErrorKind::InvalidData` if verification fails.
        pub fn open(
            mut inner: R,
            compressed_size: u64,
            info: WinZipAesInfo,
            password: &[u8],
        ) -> Result<Self> {
            let overhead = info.framing_overhead();
            if compressed_size < overhead {
                bail!(
                    "Truncated WinZip AES entry: compressed size {} < framing overhead {}",
                    compressed_size,
                    overhead
                );
            }
            let salt_len = info.strength.salt_len();
            let mut salt = vec![0u8; salt_len];
            inner.read_exact(&mut salt)?;
            let mut pwd_verify = [0u8; 2];
            inner.read_exact(&mut pwd_verify)?;

            let decryptor = WinZipAesDecryptor::new(info.strength, password, &salt, &pwd_verify)?;
            salt.zeroize();

            Ok(Self {
                inner,
                decryptor: Some(decryptor),
                remaining_ciphertext: compressed_size - overhead,
                bytes_read: (salt_len + 2) as u64,
                auth_verified: false,
            })
        }

        /// Total raw archive bytes consumed from `inner` (salt + verifier + ciphertext + auth tag once verified).
        pub fn bytes_read(&self) -> u64 {
            self.bytes_read
        }

        /// Returns `true` once the trailing 10-byte HMAC-SHA1-80 tag has been read and verified.
        pub fn is_authenticated(&self) -> bool {
            self.auth_verified
        }

        /// Explicitly verifies the trailing 10-byte authentication tag (if not already verified).
        pub fn verify_footer(&mut self) -> io::Result<()> {
            if self.auth_verified {
                return Ok(());
            }
            if self.remaining_ciphertext > 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Cannot verify WinZip AES auth tag before reading all ciphertext",
                ));
            }
            let Some(dec) = self.decryptor.take() else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "WinZip AES decryptor already consumed",
                ));
            };
            let mut tag = [0u8; WINZIP_AES_AUTH_TAG_LEN];
            self.inner.read_exact(&mut tag)?;
            self.bytes_read += WINZIP_AES_AUTH_TAG_LEN as u64;
            dec.finalize_and_verify(&tag)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            self.auth_verified = true;
            Ok(())
        }

        pub fn into_inner(self) -> R {
            self.inner
        }
    }

    impl<R: Read> Read for WinZipAesReader<R> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            if self.remaining_ciphertext == 0 {
                self.verify_footer()?;
                return Ok(0);
            }
            let max_len = (buf.len() as u64).min(self.remaining_ciphertext) as usize;
            let n = self.inner.read(&mut buf[..max_len])?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "Unexpected EOF inside WinZip AES ciphertext",
                ));
            }
            if let Some(dec) = self.decryptor.as_mut() {
                dec.decrypt_in_place(&mut buf[..n]);
            }
            self.remaining_ciphertext -= n as u64;
            self.bytes_read += n as u64;
            // Verify auth tag as soon as the final ciphertext byte is consumed so
            // streaming callers that read exact `uncompressed_size` still verify MAC.
            if self.remaining_ciphertext == 0 {
                self.verify_footer()?;
            }
            Ok(n)
        }
    }
}

#[cfg(feature = "zip-aes")]
pub use winzip_aes::{WinZipAesDecryptor, WinZipAesReader};

/// Unified decrypting `Read` wrapper for encrypted ZIP entry payloads.
pub enum ZipDecryptor<R: Read> {
    ZipCrypto(ZipCryptoReader<R>),
    #[cfg(feature = "zip-aes")]
    WinZipAes(Box<WinZipAesReader<R>>),
}

impl<R: Read> ZipDecryptor<R> {
    /// Opens the appropriate decryptor for `encryption` over `inner` (starting at `entry.data_offset`).
    pub fn open(
        inner: R,
        compressed_size: u64,
        encryption: ZipEncryptionInfo,
        password: &[u8],
    ) -> Result<Self> {
        match encryption {
            ZipEncryptionInfo::None => bail!("Cannot open ZipDecryptor for unencrypted entry"),
            ZipEncryptionInfo::ZipCrypto { check_byte } => Ok(Self::ZipCrypto(
                ZipCryptoReader::open(inner, compressed_size, password, check_byte)?,
            )),
            ZipEncryptionInfo::WinZipAes(info) => {
                #[cfg(feature = "zip-aes")]
                {
                    Ok(Self::WinZipAes(Box::new(WinZipAesReader::open(
                        inner,
                        compressed_size,
                        info,
                        password,
                    )?)))
                }
                #[cfg(not(feature = "zip-aes"))]
                {
                    let _ = (inner, compressed_size, info, password);
                    bail!(
                        "WinZip AES support is not enabled in this build; rebuild with --features zip-aes"
                    );
                }
            }
        }
    }

    /// Total raw archive bytes consumed from the underlying reader (including crypto framing).
    pub fn bytes_read(&self) -> u64 {
        match self {
            Self::ZipCrypto(r) => r.bytes_read(),
            #[cfg(feature = "zip-aes")]
            Self::WinZipAes(r) => r.bytes_read(),
        }
    }

    /// Returns `true` if the stream uses an authenticated cipher and the MAC has been verified
    /// (always `true` for unauthenticated ZipCrypto once header passed).
    pub fn is_authenticated(&self) -> bool {
        match self {
            Self::ZipCrypto(_) => true,
            #[cfg(feature = "zip-aes")]
            Self::WinZipAes(r) => r.is_authenticated(),
        }
    }
}

impl<R: Read> Read for ZipDecryptor<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::ZipCrypto(r) => r.read(buf),
            #[cfg(feature = "zip-aes")]
            Self::WinZipAes(r) => r.read(buf),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zipcrypto_encrypt(
        password: &[u8],
        header_prefix: [u8; 11],
        check_byte: u8,
        plain: &[u8],
    ) -> Vec<u8> {
        let mut enc = ZipCryptoDecryptor::from_password(password);
        let mut out = Vec::with_capacity(12 + plain.len());
        let mut hdr = [0u8; 12];
        hdr[..11].copy_from_slice(&header_prefix);
        hdr[11] = check_byte;
        for &p in &hdr {
            out.push(p ^ enc.keystream_byte());
            enc.update_keys(p);
        }
        for &p in plain {
            out.push(p ^ enc.keystream_byte());
            enc.update_keys(p);
        }
        out
    }

    #[test]
    fn test_zipcrypto_roundtrip_and_wrong_password() {
        let password = b"hunter2";
        let plaintext = b"hello world! traditional pkware zipcrypto stream test ".repeat(17);
        let crc = crc32fast::hash(&plaintext);
        let check_byte = (crc >> 24) as u8;
        let encrypted = zipcrypto_encrypt(
            password,
            [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11],
            check_byte,
            &plaintext,
        );

        // Correct password, chunked reads
        let mut reader = ZipCryptoReader::open(
            io::Cursor::new(&encrypted),
            encrypted.len() as u64,
            password,
            check_byte,
        )
        .unwrap();
        let mut decoded = Vec::new();
        let mut chunk = [0u8; 7];
        loop {
            let n = reader.read(&mut chunk).unwrap();
            if n == 0 {
                break;
            }
            decoded.extend_from_slice(&chunk[..n]);
        }
        assert_eq!(decoded, plaintext);
        assert_eq!(reader.bytes_read(), encrypted.len() as u64);

        // Wrong password must fail header verification (unless 1/256 collision; choose deterministic wrong password)
        let wrong_res = ZipCryptoReader::open(
            io::Cursor::new(&encrypted),
            encrypted.len() as u64,
            b"definitely-wrong-password",
            check_byte,
        );
        assert!(wrong_res.is_err());
    }

    #[test]
    fn test_parse_winzip_aes_extra_field() {
        // AE-2, AES-256, actual method Deflate (8)
        let mut extra = Vec::new();
        extra.extend_from_slice(&WINZIP_AES_EXTRA_TAG.to_le_bytes());
        extra.extend_from_slice(&7u16.to_le_bytes());
        extra.extend_from_slice(&2u16.to_le_bytes()); // AE-2
        extra.extend_from_slice(b"AE");
        extra.push(3); // AES-256
        extra.extend_from_slice(&8u16.to_le_bytes()); // Deflate

        let info = WinZipAesInfo::parse_from_extra(&extra).unwrap().unwrap();
        assert_eq!(info.version, WinZipAesVersion::Ae2);
        assert_eq!(info.strength, WinZipAesStrength::Aes256);
        assert_eq!(info.actual_method, 8);
        assert_eq!(info.framing_overhead(), 16 + 2 + 10);

        // Corrupt vendor ID rejected
        let mut bad = extra.clone();
        bad[6] = b'X';
        assert!(WinZipAesInfo::parse_from_extra(&bad).is_err());
    }

    #[cfg(feature = "zip-aes")]
    #[test]
    fn test_pbkdf2_rfc6070_vector() {
        let mut dk = [0u8; 20];
        winzip_aes::pbkdf2_hmac_sha1(b"password", b"salt", 1, &mut dk);
        assert_eq!(
            dk,
            [
                0x0c, 0x60, 0xc8, 0x0f, 0x96, 0x1f, 0x0e, 0x71, 0xf3, 0xa9, 0xb5, 0x24, 0xaf, 0x60,
                0x12, 0x06, 0x2f, 0xe0, 0x37, 0xa6,
            ]
        );
        winzip_aes::pbkdf2_hmac_sha1(b"password", b"salt", 2, &mut dk);
        assert_eq!(
            dk,
            [
                0xea, 0x6c, 0x01, 0x4d, 0xc7, 0x2d, 0x6f, 0x8c, 0xcd, 0x1e, 0xd9, 0x2a, 0xce, 0x1d,
                0x41, 0xf0, 0xd8, 0xde, 0x89, 0x57,
            ]
        );
    }

    #[cfg(feature = "zip-aes")]
    fn winzip_aes_encrypt(
        strength: WinZipAesStrength,
        password: &[u8],
        salt: &[u8],
        plaintext: &[u8],
    ) -> Vec<u8> {
        use aes::cipher::{BlockCipherEncrypt, KeyInit};
        use hmac::{Hmac, Mac};
        type HmacSha1 = Hmac<sha1::Sha1>;

        let key_len = strength.key_len();
        let mut derived = vec![0u8; key_len * 2 + 2];
        winzip_aes::pbkdf2_hmac_sha1(password, salt, 1000, &mut derived);
        let enc_key = &derived[..key_len];
        let mac_key = &derived[key_len..key_len * 2];
        let pwd_verify = &derived[key_len * 2..];

        let mut ciphertext = plaintext.to_vec();
        for (counter, chunk) in (1_u128..).zip(ciphertext.chunks_mut(16)) {
            let mut block = counter.to_le_bytes().into();
            match strength {
                WinZipAesStrength::Aes128 => {
                    aes::Aes128::new(&<[u8; 16]>::try_from(enc_key).unwrap().into())
                        .encrypt_block(&mut block);
                }
                WinZipAesStrength::Aes192 => {
                    aes::Aes192::new(&<[u8; 24]>::try_from(enc_key).unwrap().into())
                        .encrypt_block(&mut block);
                }
                WinZipAesStrength::Aes256 => {
                    aes::Aes256::new(&<[u8; 32]>::try_from(enc_key).unwrap().into())
                        .encrypt_block(&mut block);
                }
            }
            let ks: [u8; 16] = block.into();
            for (b, &k) in chunk.iter_mut().zip(ks.iter()) {
                *b ^= k;
            }
        }

        let mut mac = <HmacSha1 as KeyInit>::new_from_slice(mac_key).unwrap();
        mac.update(&ciphertext);
        let tag = mac.finalize().into_bytes();

        let mut out = Vec::with_capacity(salt.len() + 2 + ciphertext.len() + 10);
        out.extend_from_slice(salt);
        out.extend_from_slice(pwd_verify);
        out.extend_from_slice(&ciphertext);
        out.extend_from_slice(&tag[..10]);
        out
    }

    #[cfg(feature = "zip-aes")]
    #[test]
    fn test_winzip_aes_roundtrip_all_strengths_and_tamper_detection() {
        let password = b"correct-horse-battery-staple";
        let plaintext: Vec<u8> = (0..1037).map(|i| ((i * 29 + 7) % 256) as u8).collect();

        for (strength, version) in [
            (WinZipAesStrength::Aes128, WinZipAesVersion::Ae1),
            (WinZipAesStrength::Aes192, WinZipAesVersion::Ae2),
            (WinZipAesStrength::Aes256, WinZipAesVersion::Ae2),
        ] {
            let salt: Vec<u8> = (0..strength.salt_len())
                .map(|i| (i * 11 + 3) as u8)
                .collect();
            let blob = winzip_aes_encrypt(strength, password, &salt, &plaintext);
            let info = WinZipAesInfo {
                version,
                strength,
                actual_method: 8,
            };

            let mut reader =
                WinZipAesReader::open(io::Cursor::new(&blob), blob.len() as u64, info, password)
                    .unwrap();
            let mut decoded = Vec::new();
            let mut chunk = [0u8; 13]; // Unaligned across 16-byte AES blocks
            loop {
                let n = reader.read(&mut chunk).unwrap();
                if n == 0 {
                    break;
                }
                decoded.extend_from_slice(&chunk[..n]);
            }
            assert_eq!(decoded, plaintext);
            assert!(reader.is_authenticated());
            assert_eq!(reader.bytes_read(), blob.len() as u64);

            // Wrong password rejected
            assert!(WinZipAesReader::open(
                io::Cursor::new(&blob),
                blob.len() as u64,
                info,
                b"wrong-password",
            )
            .is_err());

            // Tampered ciphertext rejected by HMAC-SHA1-80
            let mut tampered_ct = blob.clone();
            tampered_ct[salt.len() + 2 + 5] ^= 0x01;
            let mut r = WinZipAesReader::open(
                io::Cursor::new(&tampered_ct),
                tampered_ct.len() as u64,
                info,
                password,
            )
            .unwrap();
            let mut dump = Vec::new();
            assert!(r.read_to_end(&mut dump).is_err());

            // Tampered auth tag rejected by HMAC-SHA1-80
            let mut tampered_tag = blob;
            let last = tampered_tag.len() - 1;
            tampered_tag[last] ^= 0x80;
            let mut r = WinZipAesReader::open(
                io::Cursor::new(&tampered_tag),
                tampered_tag.len() as u64,
                info,
                password,
            )
            .unwrap();
            let mut dump = Vec::new();
            assert!(r.read_to_end(&mut dump).is_err());
        }
    }
}
