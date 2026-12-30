//! Property-based tests for untrusted archive parsing and path sanitization.

use proptest::prelude::*;
use std::path::Component;
use tempfile::{NamedTempFile, TempDir};
use unpackr::archive::{detect_archive_format_from_bytes, ArchiveInspector, ZipInspector};
use unpackr::security::{resolve_safe_dest, sanitize_entry_path};

fn path_string_strategy() -> impl Strategy<Value = String> {
    prop::collection::vec(
        prop_oneof![
            Just("".to_string()),
            Just(".".to_string()),
            Just("..".to_string()),
            Just("/".to_string()),
            Just("\\".to_string()),
            Just("C:".to_string()),
            Just("foo".to_string()),
            Just("bar.txt".to_string()),
            Just("CON".to_string()),
            Just("dir\\sub".to_string()),
            Just("a\0b".to_string()),
            Just("..%2f".to_string()),
            "[a-zA-Z0-9_.\\\\/-]{0,12}",
        ],
        0..8,
    )
    .prop_map(|parts| parts.join("/"))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn sanitize_entry_path_never_panics_and_strips_traversal(raw in path_string_strategy()) {
        if let Ok(sanitized) = sanitize_entry_path(&raw) {
            prop_assert!(!sanitized.is_absolute());
            for comp in sanitized.components() {
                match comp {
                    Component::Normal(_) => {}
                    other => prop_assert!(
                        false,
                        "sanitize_entry_path({:?}) kept forbidden component {:?}",
                        raw,
                        other
                    ),
                }
            }
        }
    }

    #[test]
    fn sanitize_entry_path_arbitrary_unicode_never_panics(raw in "\\PC{0,64}") {
        if let Ok(sanitized) = sanitize_entry_path(&raw) {
            prop_assert!(!sanitized.is_absolute());
            for comp in sanitized.components() {
                prop_assert!(
                    matches!(comp, Component::Normal(_)),
                    "unexpected component {:?} for input {:?}",
                    comp,
                    raw
                );
            }
        }
    }

    #[test]
    fn resolve_safe_dest_stays_within_destination(raw in path_string_strategy()) {
        let dir = TempDir::new().unwrap();
        let dest = dir.path();
        if let Ok(resolved) = resolve_safe_dest(dest, std::path::Path::new(&raw)) {
            prop_assert!(
                resolved.starts_with(dest),
                "resolved {:?} escaped dest {:?} for raw {:?}",
                resolved,
                dest,
                raw
            );
        }
    }

    #[test]
    fn detect_archive_format_from_bytes_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..64)) {
        let _ = detect_archive_format_from_bytes(&bytes);
    }

    #[test]
    fn zip_inspector_never_panics_on_arbitrary_bytes(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
        let tmp = NamedTempFile::new().unwrap();
        std::fs::write(tmp.path(), &bytes).unwrap();
        let file_size = bytes.len() as u64;

        if let Ok(inspection) = ZipInspector::inspect(tmp.path()) {
            prop_assert!(inspection.central_directory_offset <= file_size);
            for entry in &inspection.entries {
                prop_assert!(entry.local_header_offset <= file_size);
                prop_assert!(entry.data_offset <= file_size);
                prop_assert!(entry.data_offset.saturating_add(entry.compressed_size) <= file_size);
            }
        }
    }

    #[test]
    fn zip_inspector_handles_malformed_zip64_and_eocd_headers(
        prefix in prop::collection::vec(any::<u8>(), 0..64),
        disk_num in any::<u16>(),
        cd_disk in any::<u16>(),
        entries_disk in any::<u16>(),
        entries_total in any::<u16>(),
        cd_size in any::<u32>(),
        cd_offset in any::<u32>(),
        comment in prop::collection::vec(any::<u8>(), 0..32),
        include_zip64_locator in any::<bool>(),
        zip64_offset in any::<u64>(),
    ) {
        let mut data = prefix;
        if include_zip64_locator {
            // Zip64 EOCD locator signature PK\x06\x07 (20 bytes)
            data.extend_from_slice(&[0x50, 0x4b, 0x06, 0x07]);
            data.extend_from_slice(&0u32.to_le_bytes()); // disk with zip64 EOCD
            data.extend_from_slice(&zip64_offset.to_le_bytes());
            data.extend_from_slice(&1u32.to_le_bytes()); // total disks
        }
        // Standard EOCD signature PK\x05\x06
        data.extend_from_slice(&[0x50, 0x4b, 0x05, 0x06]);
        data.extend_from_slice(&disk_num.to_le_bytes());
        data.extend_from_slice(&cd_disk.to_le_bytes());
        data.extend_from_slice(&entries_disk.to_le_bytes());
        data.extend_from_slice(&entries_total.to_le_bytes());
        data.extend_from_slice(&cd_size.to_le_bytes());
        data.extend_from_slice(&cd_offset.to_le_bytes());
        data.extend_from_slice(&(comment.len() as u16).to_le_bytes());
        data.extend_from_slice(&comment);

        let tmp = NamedTempFile::new().unwrap();
        std::fs::write(tmp.path(), &data).unwrap();
        let file_size = data.len() as u64;

        if let Ok(inspection) = ZipInspector::inspect(tmp.path()) {
            prop_assert!(inspection.central_directory_offset <= file_size);
        }
    }

    #[test]
    fn archive_inspector_never_panics_on_arbitrary_bytes(bytes in prop::collection::vec(any::<u8>(), 0..256)) {
        let tmp = NamedTempFile::new().unwrap();
        std::fs::write(tmp.path(), &bytes).unwrap();
        let _ = ArchiveInspector::inspect(tmp.path());
    }
}
