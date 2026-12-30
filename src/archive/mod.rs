pub mod entry;
pub mod format;
pub mod identity;
#[cfg(feature = "rar")]
pub mod rar;
#[cfg(feature = "rar")]
mod rar4_scan;
#[cfg(feature = "rar")]
mod rar5_scan;
#[cfg(feature = "sevenz")]
pub mod sevenz;
#[cfg(feature = "tar")]
pub mod tar_archive;
pub mod zip;
pub mod zip_crypto;

use anyhow::Result;
use std::path::Path;

pub use entry::{
    ArchiveEntryMetadata, CompressionMethod, EntryState, ZipEntryMetadata, SEVENZ_METHOD_BASE,
    TAR_METHOD_BASE, WINZIP_AES_METHOD,
};
pub use format::{
    detect_archive_format, detect_archive_format_from_bytes, find_rar_signature_offset,
    ArchiveFormat, BZIP2_SIGNATURE, GZIP_SIGNATURE, RAR4_SIGNATURE, RAR5_SIGNATURE,
    SEVENZ_SIGNATURE, XZ_SIGNATURE, ZSTD_SIGNATURE,
};
pub use identity::{compute_archive_identity, compute_multivolume_identity};
#[cfg(feature = "rar")]
pub use rar::{
    RarArchiveSession, RarEntryDecision, RarExtractor, RarInspector, RarPassOutcome,
    RarStreamOutcome,
};
#[cfg(feature = "sevenz")]
pub use sevenz::{
    SevenZEntryDecision, SevenZExtractor, SevenZInspector, SevenZPassOutcome, SevenZSession,
};
#[cfg(feature = "tar")]
pub use tar_archive::{TarEntryDecision, TarExtractor, TarInspector, TarPassOutcome};
pub use zip::{ArchiveInspection, ZipArchiveInspection, ZipInspector};
#[cfg(feature = "zip-aes")]
pub use zip_crypto::{WinZipAesDecryptor, WinZipAesReader};
pub use zip_crypto::{
    WinZipAesInfo, WinZipAesStrength, WinZipAesVersion, ZipCryptoDecryptor, ZipCryptoReader,
    ZipDecryptor, ZipEncryptionInfo, WINZIP_AES_AUTH_TAG_LEN, WINZIP_AES_EXTRA_TAG,
    ZIPCRYPTO_HEADER_LEN,
};

/// Format-dispatching archive inspector for ZIP, RAR4, RAR5, TAR*, and 7-Zip archives.
pub struct ArchiveInspector;

impl ArchiveInspector {
    /// Detects archive format from magic bytes and inspects metadata without loading entry payloads.
    pub fn inspect(path: &Path) -> Result<ArchiveInspection> {
        Self::inspect_with_password(path, None)
    }

    /// Detects archive format from magic bytes and inspects metadata, passing `password`
    /// to backends that support encrypted headers (e.g. RAR `-hp` and 7-Zip `-mhe=on`).
    pub fn inspect_with_password(
        path: &Path,
        password: Option<&[u8]>,
    ) -> Result<ArchiveInspection> {
        let format = detect_archive_format(path)?;
        match format {
            ArchiveFormat::Zip => ZipInspector::inspect(path),
            ArchiveFormat::Rar4 | ArchiveFormat::Rar5 => {
                #[cfg(feature = "rar")]
                {
                    rar::RarInspector::inspect_with_password(path, password)
                }
                #[cfg(not(feature = "rar"))]
                {
                    let _ = password;
                    anyhow::bail!(
                        "RAR archive support is not enabled in this build; rebuild with --features rar"
                    );
                }
            }
            ArchiveFormat::Tar
            | ArchiveFormat::TarGz
            | ArchiveFormat::TarBz2
            | ArchiveFormat::TarXz
            | ArchiveFormat::TarZst => {
                #[cfg(feature = "tar")]
                {
                    tar_archive::TarInspector::inspect_with_format(path, format)
                }
                #[cfg(not(feature = "tar"))]
                {
                    anyhow::bail!(
                        "TAR archive support is not enabled in this build; rebuild with --features tar"
                    );
                }
            }
            ArchiveFormat::SevenZ => {
                #[cfg(feature = "sevenz")]
                {
                    sevenz::SevenZInspector::inspect_with_password(path, password)
                }
                #[cfg(not(feature = "sevenz"))]
                {
                    let _ = password;
                    anyhow::bail!(
                        "7-Zip archive support is not enabled in this build; rebuild with --features sevenz"
                    );
                }
            }
        }
    }
}
