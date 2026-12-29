use serde::{Deserialize, Serialize};

use super::format::ArchiveFormat;

/// Base code stored in [`CompressionMethod::Unsupported`] for RAR4 methods `m1..=m5`
/// (`0x1401..=0x1405`), keeping existing exhaustive matches intact across the workspace.
pub const RAR4_METHOD_BASE: u16 = 0x1400;
/// Base code stored in [`CompressionMethod::Unsupported`] for RAR5 methods `m1..=m5`
/// (`0x1501..=0x1505`), keeping existing exhaustive matches intact across the workspace.
pub const RAR5_METHOD_BASE: u16 = 0x1500;
/// Base code stored in [`CompressionMethod::Unsupported`] for TAR stream containers
/// (`0x1600..=0x1604`), keeping existing exhaustive matches intact across the workspace.
pub const TAR_METHOD_BASE: u16 = 0x1600;
/// Base code stored in [`CompressionMethod::Unsupported`] for 7-Zip coder pipelines
/// (`0x1700..=0x170F`), keeping existing exhaustive matches intact across the workspace.
pub const SEVENZ_METHOD_BASE: u16 = 0x1700;
/// ZIP compression method ID indicating WinZip AE-1/AE-2 AES encryption (extra field `0x9901`).
pub const WINZIP_AES_METHOD: u16 = 99;

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CompressionMethod {
    Stored,
    Deflated,
    Deflate64,
    BZip2,
    Zstd,
    Unsupported(u16),
}

impl CompressionMethod {
    pub fn from_u16(val: u16) -> Self {
        match val {
            0 => CompressionMethod::Stored,
            8 => CompressionMethod::Deflated,
            9 => CompressionMethod::Deflate64,
            12 => CompressionMethod::BZip2,
            93 => CompressionMethod::Zstd,
            other => CompressionMethod::Unsupported(other),
        }
    }

    /// Maps a RAR4 header method byte (`0x30..=0x35` or `0..=5`) into [`CompressionMethod`].
    pub fn from_rar4_method(method: u8) -> Self {
        let level = if method >= 0x30 {
            method - 0x30
        } else {
            method
        };
        if level == 0 {
            CompressionMethod::Stored
        } else {
            CompressionMethod::Unsupported(RAR4_METHOD_BASE.saturating_add(level as u16))
        }
    }

    /// Maps a RAR5 compression method level (`0..=5`) into [`CompressionMethod`].
    pub fn from_rar5_method(method: u8) -> Self {
        if method == 0 {
            CompressionMethod::Stored
        } else {
            CompressionMethod::Unsupported(RAR5_METHOD_BASE.saturating_add(method as u16))
        }
    }

    /// Maps a TAR container format into [`CompressionMethod`].
    pub fn from_tar_format(format: ArchiveFormat) -> Self {
        match format {
            ArchiveFormat::Tar => CompressionMethod::Stored,
            ArchiveFormat::TarGz => CompressionMethod::Unsupported(TAR_METHOD_BASE + 1),
            ArchiveFormat::TarBz2 => CompressionMethod::Unsupported(TAR_METHOD_BASE + 2),
            ArchiveFormat::TarXz => CompressionMethod::Unsupported(TAR_METHOD_BASE + 3),
            ArchiveFormat::TarZst => CompressionMethod::Unsupported(TAR_METHOD_BASE + 4),
            _ => CompressionMethod::Unsupported(TAR_METHOD_BASE),
        }
    }

    /// Maps a 7-Zip coder method label (e.g. `"LZMA2"`, `"Copy"`, `"Deflate"`, `"BZip2"`, `"Zstd"`, `"PPMD"`)
    /// into [`CompressionMethod`].
    pub fn from_sevenz_method(label: &str) -> Self {
        let upper = label.to_ascii_uppercase();
        if upper == "COPY" || upper.is_empty() {
            CompressionMethod::Stored
        } else if upper.contains("LZMA2") {
            CompressionMethod::Unsupported(SEVENZ_METHOD_BASE + 2)
        } else if upper.contains("LZMA") {
            CompressionMethod::Unsupported(SEVENZ_METHOD_BASE + 1)
        } else if upper.contains("PPMD") {
            CompressionMethod::Unsupported(SEVENZ_METHOD_BASE + 3)
        } else if upper.contains("BZIP2") || upper.contains("BZ2") {
            CompressionMethod::Unsupported(SEVENZ_METHOD_BASE + 4)
        } else if upper.contains("DEFLATE") {
            CompressionMethod::Unsupported(SEVENZ_METHOD_BASE + 5)
        } else if upper.contains("ZSTD") {
            CompressionMethod::Unsupported(SEVENZ_METHOD_BASE + 6)
        } else if upper.contains("BCJ") {
            CompressionMethod::Unsupported(SEVENZ_METHOD_BASE + 7)
        } else if upper.contains("DELTA") {
            CompressionMethod::Unsupported(SEVENZ_METHOD_BASE + 8)
        } else {
            CompressionMethod::Unsupported(SEVENZ_METHOD_BASE + 9)
        }
    }

    /// Returns `true` if this value represents a RAR4 or RAR5 compressed method (`m1..=m5`).
    pub fn is_rar_method(&self) -> bool {
        matches!(
            self,
            CompressionMethod::Unsupported(code)
                if ((RAR4_METHOD_BASE + 1)..=(RAR4_METHOD_BASE + 5)).contains(code)
                    || ((RAR5_METHOD_BASE + 1)..=(RAR5_METHOD_BASE + 5)).contains(code)
        )
    }

    /// Returns `true` if this value represents a compressed TAR stream method.
    pub fn is_tar_method(&self) -> bool {
        matches!(
            self,
            CompressionMethod::Unsupported(code)
                if (TAR_METHOD_BASE..=(TAR_METHOD_BASE + 4)).contains(code)
        )
    }

    /// Returns `true` if this value represents a 7-Zip coder method.
    pub fn is_sevenz_method(&self) -> bool {
        matches!(
            self,
            CompressionMethod::Unsupported(code)
                if (SEVENZ_METHOD_BASE..=(SEVENZ_METHOD_BASE + 9)).contains(code)
        )
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            CompressionMethod::Stored => "Stored",
            CompressionMethod::Deflated => "Deflate",
            CompressionMethod::Deflate64 => "Deflate64",
            CompressionMethod::BZip2 => "BZip2",
            CompressionMethod::Zstd => "Zstd",
            CompressionMethod::Unsupported(WINZIP_AES_METHOD) => "WinZip-AES",
            CompressionMethod::Unsupported(0x1401) => "RAR4-m1",
            CompressionMethod::Unsupported(0x1402) => "RAR4-m2",
            CompressionMethod::Unsupported(0x1403) => "RAR4-m3",
            CompressionMethod::Unsupported(0x1404) => "RAR4-m4",
            CompressionMethod::Unsupported(0x1405) => "RAR4-m5",
            CompressionMethod::Unsupported(0x1501) => "RAR5-m1",
            CompressionMethod::Unsupported(0x1502) => "RAR5-m2",
            CompressionMethod::Unsupported(0x1503) => "RAR5-m3",
            CompressionMethod::Unsupported(0x1504) => "RAR5-m4",
            CompressionMethod::Unsupported(0x1505) => "RAR5-m5",
            CompressionMethod::Unsupported(0x1600) => "TAR",
            CompressionMethod::Unsupported(0x1601) => "TAR-Gzip",
            CompressionMethod::Unsupported(0x1602) => "TAR-BZip2",
            CompressionMethod::Unsupported(0x1603) => "TAR-XZ",
            CompressionMethod::Unsupported(0x1604) => "TAR-Zstd",
            CompressionMethod::Unsupported(0x1701) => "7z-LZMA",
            CompressionMethod::Unsupported(0x1702) => "7z-LZMA2",
            CompressionMethod::Unsupported(0x1703) => "7z-PPMD",
            CompressionMethod::Unsupported(0x1704) => "7z-BZip2",
            CompressionMethod::Unsupported(0x1705) => "7z-Deflate",
            CompressionMethod::Unsupported(0x1706) => "7z-Zstd",
            CompressionMethod::Unsupported(0x1707) => "7z-BCJ",
            CompressionMethod::Unsupported(0x1708) => "7z-Delta",
            CompressionMethod::Unsupported(0x1709) => "7z-Other",
            CompressionMethod::Unsupported(_) => "Unknown",
        }
    }

    /// Returns true if decompression support for this method is compiled into this binary.
    pub fn is_supported_in_build(&self) -> bool {
        match self {
            CompressionMethod::Stored | CompressionMethod::Deflated => true,
            CompressionMethod::Deflate64 => cfg!(feature = "deflate64"),
            CompressionMethod::BZip2 => cfg!(feature = "bzip2"),
            CompressionMethod::Zstd => cfg!(feature = "zstd"),
            CompressionMethod::Unsupported(WINZIP_AES_METHOD) => cfg!(feature = "zip-aes"),
            CompressionMethod::Unsupported(_) if self.is_rar_method() => cfg!(feature = "rar"),
            CompressionMethod::Unsupported(0x1602) => {
                cfg!(all(feature = "tar", feature = "bzip2"))
            }
            CompressionMethod::Unsupported(0x1604) => {
                cfg!(all(feature = "tar", feature = "zstd"))
            }
            CompressionMethod::Unsupported(_) if self.is_tar_method() => cfg!(feature = "tar"),
            CompressionMethod::Unsupported(0x1706) => {
                cfg!(all(feature = "sevenz", feature = "zstd"))
            }
            CompressionMethod::Unsupported(_) if self.is_sevenz_method() => {
                cfg!(feature = "sevenz")
            }
            CompressionMethod::Unsupported(_) => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EntryState {
    Pending,
    Extracting,
    Extracted,
    Verified,
    Reclaimed,
    Skipped,
    Failed(String),
}

impl EntryState {
    pub fn as_str(&self) -> &str {
        match self {
            EntryState::Pending => "PENDING",
            EntryState::Extracting => "EXTRACTING",
            EntryState::Extracted => "EXTRACTED",
            EntryState::Verified => "VERIFIED",
            EntryState::Reclaimed => "RECLAIMED",
            EntryState::Skipped => "SKIPPED",
            EntryState::Failed(_) => "FAILED",
        }
    }
}

/// Format-agnostic entry metadata shared by ZIP, RAR4, RAR5, TAR, and 7-Zip inspections.
///
/// Backward-compatible with existing v1 ZIP JSON representations: all fields added
/// beyond the original ZIP schema carry `#[serde(default)]`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveEntryMetadata {
    pub index: usize,
    pub name: String,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub compression_method: CompressionMethod,
    pub crc32: u32,
    pub local_header_offset: u64,
    pub data_offset: u64,
    pub is_dir: bool,
    pub is_symlink: bool,
    /// Normalized external attributes. For Unix entries (ZIP, RAR, TAR, 7Z alike),
    /// POSIX mode bits are placed in the upper 16 bits (`mode << 16`) so
    /// `crate::security::permissions` enforces device-node rejection and mode
    /// sanitization uniformly.
    pub external_attributes: u32,
    #[serde(default)]
    pub general_purpose_flags: u16,
    pub state: EntryState,

    // --- Additive format-agnostic fields (all #[serde(default)]) ---
    /// Whether the entry payload is encrypted (ZIP bit 0, RAR, or 7Z encryption flag).
    #[serde(default)]
    pub is_encrypted: bool,
    /// Whether `crc32` holds a valid CRC-32 checksum (false for RAR5 BLAKE2sp-only,
    /// WinZip AE-2, or TAR entries without checksums).
    #[serde(default = "default_true")]
    pub has_crc32: bool,
    /// Whether this entry depends on prior decoded history in a solid stream.
    #[serde(default)]
    pub is_solid_continuation: bool,
    /// Whether this entry spans multiple archive volumes (split before or after).
    #[serde(default)]
    pub is_split: bool,
    /// POSIX mode bits (`st_mode & 0xFFFF`) when provided by the archive host OS.
    #[serde(default)]
    pub unix_mode: Option<u32>,
    /// Whether this individual entry's payload range is verified safe for in-place hole punching.
    #[serde(default)]
    pub reclaimable: bool,
    /// Symbolic link target path when stored directly in entry metadata (e.g., RAR5 redirection or TAR).
    #[serde(default)]
    pub symlink_target: Option<String>,
    /// RAR5 BLAKE2sp 256-bit file hash, when present.
    #[serde(default)]
    pub blake2sp: Option<[u8; 32]>,
    /// Byte offset immediately after this entry's header (equals `data_offset` for sequential layouts).
    #[serde(default)]
    pub header_end_offset: Option<u64>,
    /// Safe upper bound (exclusive) for hole-punching this entry's payload without touching
    /// subsequent headers, service blocks (`QO`/`RR`), or end blocks.
    #[serde(default)]
    pub reclaim_ceiling_offset: Option<u64>,
}

/// Backward-compatible alias for [`ArchiveEntryMetadata`].
pub type ZipEntryMetadata = ArchiveEntryMetadata;

impl ArchiveEntryMetadata {
    /// Returns true if the entry is encrypted (explicit flag or ZIP GP flag bit 0).
    pub fn is_encrypted(&self) -> bool {
        self.is_encrypted || (self.general_purpose_flags & (1 << 0)) != 0
    }

    /// Returns true if the entry uses WinZip AES encryption (method ID `99`).
    pub fn is_winzip_aes(&self) -> bool {
        self.compression_method == CompressionMethod::Unsupported(WINZIP_AES_METHOD)
    }

    /// Returns true if the entry uses traditional PKWARE ZipCrypto encryption.
    pub fn is_zipcrypto(&self) -> bool {
        self.is_encrypted() && !self.is_winzip_aes()
    }

    /// Returns true if the ZIP general purpose bit flag indicates a trailing data descriptor (bit 3).
    pub fn has_data_descriptor(&self) -> bool {
        (self.general_purpose_flags & (1 << 3)) != 0
    }

    /// Return the end byte offset of the compressed data payload within the archive.
    pub fn data_end_offset(&self) -> u64 {
        self.data_offset.saturating_add(self.compressed_size)
    }

    /// Checked end byte offset of the compressed data payload within the archive.
    pub fn checked_data_end_offset(&self) -> Option<u64> {
        self.data_offset.checked_add(self.compressed_size)
    }

    /// Return the compression ratio as percentage (e.g. 70.0% space savings).
    pub fn savings_ratio(&self) -> f64 {
        if self.uncompressed_size == 0 {
            0.0
        } else {
            let saved = (self.uncompressed_size as f64 - self.compressed_size as f64).max(0.0);
            (saved / self.uncompressed_size as f64) * 100.0
        }
    }
}
