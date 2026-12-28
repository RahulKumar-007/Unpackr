pub mod entry;
pub mod format;
pub mod identity;
#[cfg(feature = "rar")]
pub mod rar;
pub mod zip;

use anyhow::Result;
use std::path::Path;

pub use entry::{ArchiveEntryMetadata, CompressionMethod, EntryState, ZipEntryMetadata};
pub use format::{
    detect_archive_format, detect_archive_format_from_bytes, find_rar_signature_offset,
    ArchiveFormat, RAR4_SIGNATURE, RAR5_SIGNATURE,
};
pub use identity::{compute_archive_identity, compute_multivolume_identity};
#[cfg(feature = "rar")]
pub use rar::{
    RarArchiveSession, RarEntryDecision, RarExtractor, RarInspector, RarPassOutcome,
};
pub use zip::{ArchiveInspection, ZipArchiveInspection, ZipInspector};

/// Format-dispatching archive inspector for ZIP, RAR4, and RAR5 archives.
pub struct ArchiveInspector;

impl ArchiveInspector {
    /// Detects archive format from magic bytes and inspects metadata without loading entry payloads.
    pub fn inspect(path: &Path) -> Result<ArchiveInspection> {
        Self::inspect_with_password(path, None)
    }

    /// Detects archive format from magic bytes and inspects metadata, passing `password`
    /// to backends that support encrypted headers (e.g. RAR `-hp`).
    pub fn inspect_with_password(
        path: &Path,
        password: Option<&[u8]>,
    ) -> Result<ArchiveInspection> {
        match detect_archive_format(path)? {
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
        }
    }
}
