use serde::{Deserialize, Serialize};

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

    pub fn as_str(&self) -> &'static str {
        match self {
            CompressionMethod::Stored => "Stored",
            CompressionMethod::Deflated => "Deflate",
            CompressionMethod::Deflate64 => "Deflate64",
            CompressionMethod::BZip2 => "BZip2",
            CompressionMethod::Zstd => "Zstd",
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZipEntryMetadata {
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
    pub external_attributes: u32,
    #[serde(default)]
    pub general_purpose_flags: u16,
    pub state: EntryState,
}

impl ZipEntryMetadata {
    /// Returns true if the ZIP general purpose bit flag indicates encryption (bit 0).
    pub fn is_encrypted(&self) -> bool {
        (self.general_purpose_flags & (1 << 0)) != 0
    }

    /// Returns true if the ZIP general purpose bit flag indicates a trailing data descriptor (bit 3).
    pub fn has_data_descriptor(&self) -> bool {
        (self.general_purpose_flags & (1 << 3)) != 0
    }

    /// Return the end byte offset of the compressed data payload within the archive
    pub fn data_end_offset(&self) -> u64 {
        self.data_offset.saturating_add(self.compressed_size)
    }

    /// Checked end byte offset of the compressed data payload within the archive.
    pub fn checked_data_end_offset(&self) -> Option<u64> {
        self.data_offset.checked_add(self.compressed_size)
    }

    /// Return the compression ratio as percentage (e.g. 70.0% space savings)
    pub fn savings_ratio(&self) -> f64 {
        if self.uncompressed_size == 0 {
            0.0
        } else {
            let saved = (self.uncompressed_size as f64 - self.compressed_size as f64).max(0.0);
            (saved / self.uncompressed_size as f64) * 100.0
        }
    }
}
