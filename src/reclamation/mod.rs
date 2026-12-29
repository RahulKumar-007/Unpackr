pub mod error;
pub mod fs_metrics;
pub mod puncher;
#[cfg(windows)]
pub mod win_fs;

pub use error::ReclamationError;
pub use fs_metrics::{
    check_reclaim_writable, get_free_disk_bytes, get_physical_allocated_bytes,
    get_process_rss_bytes, get_sparse_granularity, get_volume_info, list_volumes,
    open_sequential_read, supports_sparse_files, user_downloads_dir, SleepGuard, VolumeInfo,
};
pub use puncher::{
    compute_inward_reclaim_range, merge_byte_range, ArchiveHolePuncher, ArchiveTailTruncator,
    ReclaimMode, DEFAULT_BLOCK_SIZE,
};
