use crate::security::path::PathSecurityError;
use std::path::PathBuf;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum ExtractionError {
    #[error("Security violation for entry '{entry}': {source}")]
    Security {
        entry: String,
        source: PathSecurityError,
    },

    #[error("CRC-32 checksum mismatch for entry '{entry}': expected 0x{expected:08X}, computed 0x{actual:08X}")]
    CrcMismatch {
        entry: String,
        expected: u32,
        actual: u32,
    },

    #[error("Uncompressed size mismatch for entry '{entry}': expected {expected} bytes, got {actual} bytes")]
    SizeMismatch {
        entry: String,
        expected: u64,
        actual: u64,
    },

    #[error("Suspicious compression ratio exceeded limit for entry '{entry}' (ratio: {ratio:.1}x, limit: {limit:.1}x)")]
    SuspiciousCompressionRatio {
        entry: String,
        ratio: f64,
        limit: f64,
    },

    #[error("Destination collision for entry '{entry}': target file '{path}' already exists")]
    DestinationCollision { entry: String, path: PathBuf },

    #[error("Unsupported compression method: {0:?}")]
    UnsupportedCompression(crate::archive::CompressionMethod),

    #[error("I/O error during extraction of '{entry}': {source}")]
    Io {
        entry: String,
        #[source]
        source: std::io::Error,
    },

    #[error("Security violation for entry '{entry}': {reason}")]
    ForbiddenDeviceType { entry: String, reason: &'static str },

    #[error("Resource limit exceeded: {0}")]
    ResourceLimitExceeded(String),

    #[error("Insufficient disk space: {reason} (available: {available} B, required/limit: {required} B)")]
    InsufficientDiskSpace {
        available: u64,
        required: u64,
        reason: String,
    },

    #[error("Encrypted entry '{entry}' is not supported")]
    EncryptedEntry { entry: String },

    #[error("Encrypted archive headers (-hp) are not supported: {message}")]
    EncryptedHeaders { message: String },

    #[error("In-place reclamation is not supported for this archive: {reason}")]
    UnsupportedReclaim { reason: String },

    #[error("Streaming mid-entry reclamation is not supported for this archive: {reason}")]
    UnsupportedStreamReclaim { reason: String },

    #[error("RAR archive support is not enabled in this build; rebuild with --features rar")]
    RarFeatureDisabled,

    #[error("TAR archive support is not enabled in this build; rebuild with --features tar")]
    TarFeatureDisabled,

    #[error("7-Zip archive support is not enabled in this build; rebuild with --features sevenz")]
    SevenZFeatureDisabled,

    #[error("WinZip AES support is not enabled in this build; rebuild with --features zip-aes")]
    WinZipAesFeatureDisabled,

    #[error("Invalid selection glob pattern: {0}")]
    InvalidPattern(String),

    #[error("Archive error: {0}")]
    Archive(String),
}
